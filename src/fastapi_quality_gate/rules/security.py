"""Declarative security-policy rules (FQG2xx).

These rules analyse what the **contract declares**.  A declaration is a claim,
not proof of enforcement, and absence of a declaration is not proof of a
vulnerability.  The finding *kind* makes that distinction explicit.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterator
from fnmatch import fnmatchcase
from typing import Any
from urllib.parse import SplitResult, urlsplit, urlunsplit

from fastapi_quality_gate.context import AnalysisContext
from fastapi_quality_gate.document import MUTATING_METHODS, Operation
from fastapi_quality_gate.models import Category, Finding, FindingKind, OptionSpec, RuleMeta, Scope, Severity
from fastapi_quality_gate.rules.base import Rule, matches_any
from fastapi_quality_gate.schemas import walk_schema
from fastapi_quality_gate.sourcemap import escape_token

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0", "[::1]"})  # noqa: S104 - data, not a bind


def _normalise(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


class UndefinedSecurityScheme(Rule):
    """A security requirement names a scheme that is not defined."""

    meta = RuleMeta(
        id="FQG201",
        slug="undefined-security-scheme",
        name="Undefined security scheme",
        description="A security requirement references a scheme missing from components.securitySchemes.",
        category=Category.SECURITY,
        default_severity=Severity.HIGH,
        default_kind=FindingKind.DEFECT,
        explanation=(
            "Each name in a security requirement must exist in components.securitySchemes. "
            "Otherwise tools cannot tell clients how to authenticate, and gateways that "
            "enforce the contract may reject or skip the requirement."
        ),
        suggestion="Define the scheme under components.securitySchemes or fix the requirement name.",
        scope=Scope.OPERATION,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        doc = ctx.document
        components = doc.data.get("components")
        schemes = components.get("securitySchemes") if isinstance(components, dict) else None
        defined = set(schemes) if isinstance(schemes, dict) else set()
        yield from self._check_list(ctx, doc.data.get("security"), "/security", defined, None)
        for op in doc.operations:
            yield from self._check_list(ctx, op.node.get("security"), f"{op.pointer}/security", defined, op)

    def _check_list(
        self, ctx: AnalysisContext, requirements: Any, base: str, defined: set[str], op: Operation | None
    ) -> Iterator[Finding]:
        if not isinstance(requirements, list):
            return
        for index, requirement in enumerate(requirements):
            if not isinstance(requirement, dict):
                continue
            for name in requirement:
                if name not in defined:
                    where = op.label if op else "global security"
                    yield ctx.finding(
                        self.meta,
                        f"{where}: security scheme {name!r} is not defined in components.securitySchemes.",
                        location=ctx.location(op, pointer=f"{base}/{index}/{escape_token(str(name))}"),
                        evidence={"scheme": name},
                    )


def _public_match(op: Operation, patterns: tuple[str, ...]) -> bool:
    """Match ``"METHOD /path-glob"``, ``"* /path-glob"`` or ``"/path-glob"`` patterns."""
    for pattern in patterns:
        parts = pattern.split(None, 1)
        if len(parts) == 2:
            method, path_glob = parts
            if method != "*" and method.lower() != op.method:
                continue
        else:
            path_glob = parts[0] if parts else ""
        if fnmatchcase(op.path, path_glob):
            return True
    return False


class UnauthenticatedOperation(Rule):
    """Operations that declare no authentication."""

    meta = RuleMeta(
        id="FQG202",
        slug="unauthenticated-operation",
        name="Operation without declared authentication",
        description="An operation declares no security requirement.",
        category=Category.SECURITY,
        default_severity=Severity.LOW,
        default_kind=FindingKind.UNVERIFIABLE,
        explanation=(
            "Without configuration this is an unverifiable observation: the contract declares "
            "no authentication, but it may be enforced by a gateway, a middleware or a "
            "dependency that FastAPI does not reflect in OpenAPI. Set policies.require-security "
            "and policies.public-operations to turn it into an enforceable team policy."
        ),
        suggestion=(
            "Declare a security scheme (for example with fastapi.security dependencies), or list "
            "the operation under policies.public-operations if it is public by design."
        ),
        scope=Scope.OPERATION,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        doc = ctx.document
        policy = ctx.config.policies
        enforce = policy.require_security != "off"
        considered = [
            op
            for op in doc.operations
            if op.method not in {"options", "head"}
            and (policy.require_security == "all" or op.method in MUTATING_METHODS)
            and not _public_match(op, policy.public_operations)
        ]
        if enforce:
            for op in considered:
                anonymous = doc.allows_anonymous(op)
                if anonymous or not doc.effective_security(op):
                    reason = (
                        "allows anonymous access (its security list contains an empty requirement)"
                        if anonymous
                        else "declares no authentication"
                    )
                    yield ctx.finding(
                        self.meta,
                        f"{op.label} {reason}, but policy require-security = {policy.require_security!r} requires it.",
                        location=ctx.location(op),
                        severity=Severity.HIGH,
                        kind=FindingKind.POLICY_VIOLATION,
                        evidence={
                            "policy": policy.require_security,
                            "explicitly_public": "security" in op.node,
                            "optional_authentication": anonymous,
                        },
                    )
            return
        if not any(doc.effective_security(op) for op in doc.operations):
            if considered:
                yield ctx.finding(
                    self.meta,
                    f"No operation declares authentication; {len(considered)} state-changing "
                    "operation(s) are unauthenticated according to the contract.",
                    location=ctx.location(pointer=""),
                    evidence={"operations": [op.label for op in considered[:20]], "count": len(considered)},
                )
            return
        for op in considered:
            requirements, origin = doc.security_requirements(op)
            if requirements == [] and origin == "operation":
                continue  # explicitly public: a deliberate declaration
            if not doc.effective_security(op):
                yield ctx.finding(
                    self.meta,
                    f"{op.label} changes state but declares no authentication, unlike other operations.",
                    location=ctx.location(op),
                )


_CREDENTIAL_EXACT = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "hashedpassword",
        "passwordhash",
        "passwordsalt",
        "salt",
        "secret",
        "secretkey",
        "clientsecret",
        "apisecret",
        "apikey",
        "privatekey",
        "signingkey",
        "encryptionkey",
        "hmacsecret",
    }
)
_CREDENTIAL_SUFFIX = ("password", "passwordhash", "secretkey", "clientsecret", "privatekey", "apikey", "apisecret")
_PII_EXACT = frozenset(
    {
        "ssn",
        "cpf",
        "cnpj",
        "creditcard",
        "cvv",
        "cvc",
        "nationalid",
        "taxid",
        "taxnumber",
        "socialsecuritynumber",
        "creditcardnumber",
        "cardnumber",
        "passportnumber",
    }
)
_PII_SUFFIX = ("socialsecuritynumber", "creditcardnumber", "cardnumber", "passportnumber")


_FLAG_NAME = re.compile(r"^(has|is)([_-]|[A-Z])")


def classify_property(name: str, extra_credentials: frozenset[str], extra_pii: frozenset[str]) -> str | None:
    """Return ``"credential"``, ``"pii"`` or ``None`` for a property name.

    Names like ``has_password`` / ``isSecret`` describe a flag *about* a secret,
    not the secret itself, and are never classified.
    """
    norm = _normalise(name)
    if not norm or _FLAG_NAME.match(name):
        return None
    if norm in _CREDENTIAL_EXACT or norm in extra_credentials or norm.endswith(_CREDENTIAL_SUFFIX):
        return "credential"
    if norm in _PII_EXACT or norm in extra_pii or norm.endswith(_PII_SUFFIX):
        return "pii"
    return None


class SensitiveSchemaFields(Rule):
    """Credential or PII-looking properties reachable from a response."""

    meta = RuleMeta(
        id="FQG203",
        slug="sensitive-schema-fields",
        name="Sensitive field exposed in a response schema",
        description="A schema reachable from a response declares a credential-like or PII-like property.",
        category=Category.SECURITY,
        default_severity=Severity.MEDIUM,
        default_kind=FindingKind.WARNING,
        explanation=(
            "The finding is about the *contract*: a response model can return the field. It "
            "does not prove that a value is actually sent, and some fields are legitimate "
            "(a user reading their own CPF). A credential-like name (hashed_password, secret, "
            "api_key...) is reported HIGH, PII-like names MEDIUM. Fields that appear only in "
            "request schemas (a 'password' in a login body) are expected and never reported. "
            "writeOnly properties and boolean/date flags such as has_password are ignored."
        ),
        suggestion=(
            "Return a dedicated response model without the field (FastAPI response_model=...), "
            "mark it writeOnly, or list it under this rule's 'ignore' option if intentional."
        ),
        scope=Scope.SCHEMA,
        options={
            "extra-credential-names": OptionSpec("list[str]", [], "Additional credential-like property names."),
            "extra-pii-names": OptionSpec("list[str]", [], "Additional PII-like property names."),
            "ignore": OptionSpec("list[str]", [], "Globs matched against 'SchemaName.property' (or the JSON pointer)."),
        },
    )
    _PREFIX = "#/components/schemas/"

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        doc = ctx.document
        creds = frozenset(_normalise(n) for n in ctx.option(self.meta, "extra-credential-names"))
        pii = frozenset(_normalise(n) for n in ctx.option(self.meta, "extra-pii-names"))
        ignore: list[str] = ctx.option(self.meta, "ignore")
        components = doc.data.get("components")
        schemas = components.get("schemas") if isinstance(components, dict) else {}
        if not isinstance(schemas, dict):
            schemas = {}

        reached: dict[str, tuple[str, Operation | None]] = {}  # component -> (via label, via operation)
        queue: deque[str] = deque()
        reported: set[str] = set()

        def scan(
            root: dict[str, Any], pointer: str, via: str, owner: str | None, via_op: Operation | None
        ) -> Iterator[Finding]:
            for ptr, node in walk_schema(root, pointer):
                ref = node.get("$ref")
                if isinstance(ref, str) and ref.startswith(self._PREFIX):
                    name = ref[len(self._PREFIX) :]
                    if name in schemas and name not in reached:
                        reached[name] = (via, via_op)
                        queue.append(name)
                props = node.get("properties")
                if isinstance(props, dict):
                    for prop, prop_schema in props.items():
                        finding = self._property(
                            ctx, ptr, prop, prop_schema, owner, via, via_op, creds, pii, ignore, reported
                        )
                        if finding is not None:
                            yield finding

        for op in doc.operations:
            for status, response, pointer in doc.response_items(op):
                content = response.get("content")
                if not isinstance(content, dict):
                    continue
                for media_type, media in content.items():
                    schema = media.get("schema") if isinstance(media, dict) else None
                    if isinstance(schema, dict):
                        base = f"{pointer}/content/{escape_token(str(media_type))}/schema"
                        yield from scan(schema, base, f"{op.label} -> {status}", None, op)
        while queue:
            name = queue.popleft()
            schema = schemas[name]
            if isinstance(schema, dict):
                via, via_op = reached[name]
                yield from scan(schema, f"/components/schemas/{escape_token(name)}", via, name, via_op)

    def _property(
        self,
        ctx: AnalysisContext,
        schema_ptr: str,
        prop: str,
        prop_schema: Any,
        owner: str | None,
        via: str,
        via_op: Operation | None,
        creds: frozenset[str],
        pii: frozenset[str],
        ignore: list[str],
        reported: set[str],
    ) -> Finding | None:
        pointer = f"{schema_ptr}/properties/{escape_token(str(prop))}"
        if pointer in reported:
            return None
        category = classify_property(str(prop), creds, pii)
        if category is None:
            return None
        if isinstance(prop_schema, dict):
            if prop_schema.get("writeOnly") is True:
                return None
            if prop_schema.get("type") == "boolean" or prop_schema.get("format") in {"date", "date-time"}:
                return None
        label = f"{owner}.{prop}" if owner else str(prop)
        if matches_any(label, ignore) or matches_any(pointer, ignore):
            return None
        reported.add(pointer)
        return ctx.finding(
            self.meta,
            f"{label}: {'credential-like' if category == 'credential' else 'personal-data-like'} "
            f"property is reachable from a response ({via}).",
            location=ctx.location(pointer=pointer, anchor=via_op),
            severity=Severity.HIGH if category == "credential" else Severity.MEDIUM,
            evidence={"property": str(prop), "class": category, "schema": owner, "reachable_from": via},
        )


_SENSITIVE_QUERY = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "apikey",
        "apisecret",
        "authorization",
        "auth",
        "clientsecret",
        "sessionid",
        "jwt",
        "bearer",
    }
)


class SensitiveQueryParameter(Rule):
    """Secrets passed in the URL query string."""

    meta = RuleMeta(
        id="FQG204",
        slug="sensitive-query-parameter",
        name="Secret in query string",
        description="A query parameter looks like a credential (password, token, api_key...).",
        category=Category.SECURITY,
        default_severity=Severity.MEDIUM,
        default_kind=FindingKind.WARNING,
        explanation=(
            "URLs are written to access logs, browser history, proxies and Referer headers, so "
            "secrets in the query string leak far more easily than secrets in headers or bodies."
        ),
        suggestion=(
            "Send the value in the Authorization header or the request body. If a one-time "
            "token in a link is unavoidable, add the parameter name to the 'allowed-names' option."
        ),
        scope=Scope.OPERATION,
        options={"allowed-names": OptionSpec("list[str]", [], "Query parameter names that are acceptable.")},
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        allowed = {_normalise(n) for n in ctx.option(self.meta, "allowed-names")}
        for op in ctx.document.operations:
            for param in ctx.document.parameters(op):
                if param.location != "query" or param.name is None:
                    continue
                norm = _normalise(param.name)
                if norm in _SENSITIVE_QUERY and norm not in allowed:
                    yield ctx.finding(
                        self.meta,
                        f"{op.label}: query parameter {param.name!r} looks like a secret.",
                        location=ctx.location(op, pointer=param.pointer),
                        evidence={"parameter": param.name},
                    )


class InsecureTransport(Rule):
    """Plain ``http://`` URLs for servers and authentication endpoints."""

    meta = RuleMeta(
        id="FQG205",
        slug="insecure-transport",
        name="Cleartext HTTP URL",
        description="A server or authentication URL uses http:// on a non-local host.",
        category=Category.SECURITY,
        default_severity=Severity.MEDIUM,
        default_kind=FindingKind.WARNING,
        explanation=(
            "Credentials, tokens and data sent over http:// can be read and modified on the "
            "network. The declaration may differ from production (TLS can be terminated in "
            "front of the app), which is why this is a warning."
        ),
        suggestion="Use https:// URLs, or keep http:// only for localhost development servers.",
        scope=Scope.DOCUMENT,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        data = ctx.document.data
        servers = data.get("servers")
        if isinstance(servers, list):
            for index, server in enumerate(servers):
                if isinstance(server, dict):
                    yield from self._url(ctx, server.get("url"), f"/servers/{index}/url")
        components = data.get("components")
        schemes = components.get("securitySchemes") if isinstance(components, dict) else None
        if not isinstance(schemes, dict):
            return
        for name, scheme in schemes.items():
            base = f"/components/securitySchemes/{escape_token(str(name))}"
            if not isinstance(scheme, dict):
                continue
            yield from self._url(ctx, scheme.get("openIdConnectUrl"), f"{base}/openIdConnectUrl")
            flows = scheme.get("flows")
            if isinstance(flows, dict):
                for flow_name, flow in flows.items():
                    if isinstance(flow, dict):
                        for key in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                            yield from self._url(ctx, flow.get(key), f"{base}/flows/{flow_name}/{key}")

    def _url(self, ctx: AnalysisContext, url: Any, pointer: str) -> Iterator[Finding]:
        if not isinstance(url, str):
            return
        try:
            parts = urlsplit(url)
        except ValueError:
            return
        host = (parts.hostname or "").lower()
        is_local = host in _LOCAL_HOSTS or host.endswith(".localhost") or host == ""
        if parts.scheme.lower() == "http" and not is_local:
            shown = _redact_userinfo(url, parts)
            yield ctx.finding(
                self.meta,
                f"URL {shown!r} uses cleartext HTTP.",
                location=ctx.location(pointer=pointer),
                evidence={"url": shown, "credentials_in_url": parts.username is not None or parts.password is not None},
            )


def _redact_userinfo(url: str, parts: SplitResult) -> str:
    """Replace ``user:password@`` in ``url`` with ``***@`` so secrets never reach a report."""
    if "@" not in parts.netloc:
        return url
    host = parts.netloc.rsplit("@", 1)[1]
    return urlunsplit((parts.scheme, f"***@{host}", parts.path, parts.query, parts.fragment))


class SecurityResponsesUndocumented(Rule):
    """Secured operations that never document an auth failure."""

    meta = RuleMeta(
        id="FQG206",
        slug="security-responses-undocumented",
        name="Authentication failure not documented",
        description="A secured operation documents no 401/403/4XX/default response.",
        category=Category.SECURITY,
        default_severity=Severity.LOW,
        default_kind=FindingKind.RECOMMENDATION,
        explanation=(
            "FastAPI adds a 422 response automatically but never 401 or 403. Without them, "
            "generated clients and test suites do not know how an authentication failure looks, "
            "and consumers cannot tell a missing token from a malformed request."
        ),
        suggestion="Add responses={401: {...}, 403: {...}} to the route or to the router that declares the dependency.",
        scope=Scope.OPERATION,
        options={
            "accepted-statuses": OptionSpec(
                "list[str]", ["401", "403", "4XX", "default"], "Any of these documents an auth failure."
            )
        },
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        configured: list[str] = ctx.option(self.meta, "accepted-statuses")
        accepted = {s.upper() for s in configured}
        doc = ctx.document
        for op in doc.operations:
            if not doc.effective_security(op):
                continue
            responses = op.node.get("responses")
            statuses = {str(s).upper() for s in responses} if isinstance(responses, dict) else set()
            if not statuses & accepted:
                yield ctx.finding(
                    self.meta,
                    f"{op.label} is secured but documents none of: {', '.join(configured)}.",
                    location=ctx.location(op, pointer=f"{op.pointer}/responses"),
                    evidence={"documented_statuses": sorted(statuses)},
                )
