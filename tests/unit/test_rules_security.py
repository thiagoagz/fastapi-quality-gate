"""Declarative security-policy rules."""

from __future__ import annotations

from typing import Any

import pytest

from fastapi_quality_gate import FindingKind, Severity
from helpers import only, op, run, spec

BEARER = {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}}
SECURED = [{"bearer": []}]


def response_with(schema: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"200": {"description": "ok", "content": {"application/json": {"schema": schema}}}, **extra}


class TestUndefinedSecurityScheme:
    def test_operation_and_global_requirements_are_checked(self) -> None:
        document = spec({"/a": {"get": op(security=[{"missing": []}])}}, BEARER, security=[{"also-missing": []}])
        findings = only(run(document), "undefined-security-scheme")
        assert {f.evidence["scheme"] for f in findings} == {"missing", "also-missing"}
        assert all(f.kind is FindingKind.DEFECT and f.severity is Severity.HIGH for f in findings)

    def test_defined_schemes_pass(self) -> None:
        document = spec({"/a": {"get": op(security=SECURED)}}, BEARER)
        assert only(run(document), "undefined-security-scheme") == []

    def test_global_requirement_is_reported_once_not_per_operation(self) -> None:
        document = spec({"/a": {"get": op()}, "/b": {"get": op()}}, BEARER, security=[{"nope": []}])
        assert len(only(run(document), "undefined-security-scheme")) == 1


class TestUnauthenticatedOperation:
    def test_without_policy_everything_open_is_one_unverifiable_observation(self) -> None:
        document = spec({"/a": {"post": op()}, "/b": {"delete": op()}, "/c": {"get": op()}})
        (finding,) = only(run(document), "unauthenticated-operation")
        assert finding.kind is FindingKind.UNVERIFIABLE and finding.severity is Severity.LOW
        assert finding.evidence["count"] == 2  # GET is not state-changing

    def test_no_findings_when_no_mutating_operations_exist(self) -> None:
        assert only(run(spec({"/a": {"get": op()}})), "unauthenticated-operation") == []

    def test_inconsistent_operation_is_flagged_when_others_are_secured(self) -> None:
        document = spec({"/a": {"post": op(security=SECURED)}, "/b": {"delete": op()}}, BEARER)
        (finding,) = only(run(document), "unauthenticated-operation")
        assert finding.location.operation_label() == "DELETE /b"
        assert finding.kind is FindingKind.UNVERIFIABLE

    def test_explicit_empty_security_is_a_deliberate_public_declaration(self) -> None:
        document = spec({"/a": {"post": op(security=SECURED)}, "/login": {"post": op(security=[])}}, BEARER)
        assert only(run(document), "unauthenticated-operation") == []

    def test_global_security_covers_operations(self) -> None:
        document = spec({"/a": {"post": op()}, "/b": {"delete": op()}}, BEARER, security=SECURED)
        assert only(run(document), "unauthenticated-operation") == []

    def test_policy_turns_it_into_an_enforceable_violation(self) -> None:
        document = spec({"/a": {"post": op(security=SECURED)}, "/b": {"delete": op()}, "/c": {"get": op()}}, BEARER)
        table = {"policies": {"require-security": "mutating"}}
        (finding,) = only(run(document, table), "unauthenticated-operation")
        assert finding.kind is FindingKind.POLICY_VIOLATION and finding.severity is Severity.HIGH
        assert finding.location.operation_label() == "DELETE /b"

    def test_policy_all_also_covers_reads_but_not_options_or_head(self) -> None:
        document = spec({"/c": {"get": op(), "head": op(), "options": op()}}, BEARER)
        findings = only(run(document, {"policies": {"require-security": "all"}}), "unauthenticated-operation")
        assert [f.location.method for f in findings] == ["get"]

    @pytest.mark.parametrize("pattern", ["POST /login", "post /login", "* /login", "/login", "POST /log*", "* /*"])
    def test_public_operation_patterns(self, pattern: str) -> None:
        document = spec({"/login": {"post": op()}}, BEARER)
        table = {"policies": {"require-security": "all", "public-operations": [pattern]}}
        assert only(run(document, table), "unauthenticated-operation") == []

    def test_public_pattern_must_match_method_and_path(self) -> None:
        document = spec({"/login": {"post": op(), "put": op()}}, BEARER)
        table = {"policies": {"require-security": "mutating", "public-operations": ["POST /login"]}}
        (finding,) = only(run(document, table), "unauthenticated-operation")
        assert finding.location.method == "put"

    def test_policy_treats_explicit_empty_security_as_unsecured_unless_listed_public(self) -> None:
        document = spec({"/a": {"post": op(security=[])}}, BEARER)
        (finding,) = only(run(document, {"policies": {"require-security": "mutating"}}), "unauthenticated-operation")
        assert finding.evidence["explicitly_public"] is True


class TestSensitiveSchemaFields:
    def doc(
        self, schemas: dict[str, Any], response_ref: str = "User", *, request_ref: str | None = None
    ) -> dict[str, Any]:
        item: dict[str, Any] = {"responses": response_with({"$ref": f"#/components/schemas/{response_ref}"})}
        if request_ref:
            item["requestBody"] = {
                "content": {"application/json": {"schema": {"$ref": f"#/components/schemas/{request_ref}"}}}
            }
        return spec({"/users": {"post": item}}, {"schemas": schemas})

    def test_credential_in_response_schema_is_high(self) -> None:
        document = self.doc(
            {
                "User": {
                    "type": "object",
                    "properties": {"id": {"type": "integer"}, "hashed_password": {"type": "string"}},
                }
            }
        )
        (finding,) = only(run(document), "sensitive-schema-fields")
        assert finding.severity is Severity.HIGH and finding.kind is FindingKind.WARNING
        assert finding.location.pointer == "/components/schemas/User/properties/hashed_password"
        assert "POST /users -> 200" in finding.message

    def test_request_only_password_is_expected_and_never_reported(self) -> None:
        document = self.doc(
            {
                "User": {"type": "object", "properties": {"id": {"type": "integer"}}},
                "UserCreate": {"type": "object", "properties": {"password": {"type": "string"}}},
            },
            request_ref="UserCreate",
        )
        assert only(run(document), "sensitive-schema-fields") == []

    def test_reachability_follows_nested_and_array_references(self) -> None:
        schemas = {
            "Page": {
                "type": "object",
                "properties": {"items": {"type": "array", "items": {"$ref": "#/components/schemas/Account"}}},
            },
            "Account": {"type": "object", "properties": {"owner": {"$ref": "#/components/schemas/Owner"}}},
            "Owner": {"type": "object", "properties": {"cpf": {"type": "string"}}},
            "Unrelated": {"type": "object", "properties": {"password": {"type": "string"}}},
        }
        findings = only(run(self.doc(schemas, "Page")), "sensitive-schema-fields")
        assert [f.evidence["property"] for f in findings] == ["cpf"]
        assert findings[0].severity is Severity.MEDIUM  # personal data, not a credential

    def test_cycles_terminate(self) -> None:
        schemas = {
            "Node": {
                "type": "object",
                "properties": {"parent": {"$ref": "#/components/schemas/Node"}, "secret": {"type": "string"}},
            }
        }
        assert len(only(run(self.doc(schemas, "Node")), "sensitive-schema-fields")) == 1

    @pytest.mark.parametrize(
        "prop",
        [{"type": "boolean"}, {"type": "string", "format": "date-time"}, {"type": "string", "writeOnly": True}],
    )
    def test_flags_metadata_and_write_only_properties_are_ignored(self, prop: dict[str, Any]) -> None:
        document = self.doc({"User": {"type": "object", "properties": {"password": prop}}})
        assert only(run(document), "sensitive-schema-fields") == []

    @pytest.mark.parametrize(
        "name", ["hashedPassword", "Password-Hash", "client_secret", "apiKey", "private_key", "new_password"]
    )
    def test_name_normalisation_covers_common_spellings(self, name: str) -> None:
        document = self.doc({"User": {"type": "object", "properties": {name: {"type": "string"}}}})
        assert len(only(run(document), "sensitive-schema-fields")) == 1

    @pytest.mark.parametrize(
        "name", ["access_token", "refresh_token", "token_type", "username", "passenger", "keyboard", "has_password"]
    )
    def test_ordinary_names_are_not_flagged(self, name: str) -> None:
        document = self.doc({"User": {"type": "object", "properties": {name: {"type": "string"}}}})
        assert only(run(document), "sensitive-schema-fields") == []

    def test_inline_response_schemas_are_checked(self) -> None:
        document = spec(
            {
                "/a": {
                    "get": op(
                        responses=response_with({"type": "object", "properties": {"password": {"type": "string"}}})
                    )
                }
            }
        )
        (finding,) = only(run(document), "sensitive-schema-fields")
        assert "/responses/200/content/application~1json/schema/properties/password" in (finding.location.pointer or "")

    def test_shared_responses_in_components_are_followed(self) -> None:
        document = spec(
            {"/a": {"get": op(responses={"200": {"$ref": "#/components/responses/R"}})}},
            {
                "responses": {
                    "R": {
                        "description": "ok",
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/S"}}},
                    }
                },
                "schemas": {"S": {"type": "object", "properties": {"secret": {"type": "string"}}}},
            },
        )
        assert len(only(run(document), "sensitive-schema-fields")) == 1

    def test_options_extend_and_ignore(self) -> None:
        schemas = {
            "User": {"type": "object", "properties": {"rg": {"type": "string"}, "hashed_password": {"type": "string"}}}
        }
        table = {"rules": {"sensitive-schema-fields": {"extra-pii-names": ["rg"], "ignore": ["User.hashed_password"]}}}
        findings = only(run(self.doc(schemas), table), "sensitive-schema-fields")
        assert [f.evidence["property"] for f in findings] == ["rg"]

    def test_severity_can_be_raised_by_configuration(self) -> None:
        document = self.doc({"User": {"type": "object", "properties": {"cpf": {"type": "string"}}}})
        (finding,) = only(run(document, {"rules": {"sensitive-schema-fields": "critical"}}), "sensitive-schema-fields")
        assert finding.severity is Severity.CRITICAL


class TestSensitiveQueryParameter:
    def param(self, name: str, where: str = "query") -> dict[str, Any]:
        return spec({"/a": {"get": op(parameters=[{"name": name, "in": where, "schema": {"type": "string"}}])}})

    @pytest.mark.parametrize("name", ["api_key", "apiKey", "token", "password", "access-token", "Secret"])
    def test_secrets_in_query_strings(self, name: str) -> None:
        assert len(only(run(self.param(name)), "sensitive-query-parameter")) == 1

    def test_header_parameters_are_fine(self) -> None:
        assert only(run(self.param("api_key", "header")), "sensitive-query-parameter") == []

    def test_ordinary_names_are_fine(self) -> None:
        assert only(run(self.param("page")), "sensitive-query-parameter") == []

    def test_allowed_names_option(self) -> None:
        table = {"rules": {"sensitive-query-parameter": {"allowed-names": ["token"]}}}
        assert only(run(self.param("token"), table), "sensitive-query-parameter") == []


class TestInsecureTransport:
    @pytest.mark.parametrize("url", ["http://api.example.com", "HTTP://api.example.com/v1"])
    def test_cleartext_servers(self, url: str) -> None:
        (finding,) = only(run(spec(servers=[{"url": url}])), "insecure-transport")
        assert finding.kind is FindingKind.WARNING and finding.location.pointer == "/servers/0/url"

    @pytest.mark.parametrize(
        "url",
        [
            "https://api.example.com",
            "http://localhost:8000",
            "http://127.0.0.1",
            "http://[::1]:80",
            "http://dev.localhost",
            "/relative",
            "https://x/{v}",
        ],
    )
    def test_safe_or_local_servers(self, url: str) -> None:
        assert only(run(spec(servers=[{"url": url}])), "insecure-transport") == []

    def test_oauth_and_openid_urls(self) -> None:
        components = {
            "securitySchemes": {
                "o": {
                    "type": "oauth2",
                    "flows": {
                        "password": {"tokenUrl": "http://auth.example.com/token", "scopes": {}},
                        "implicit": {"authorizationUrl": "https://ok.example.com/a", "scopes": {}},
                    },
                },
                "i": {"type": "openIdConnect", "openIdConnectUrl": "http://id.example.com/.well-known"},
            }
        }
        findings = only(run(spec({}, components)), "insecure-transport")
        assert len(findings) == 2


class TestSecurityResponsesUndocumented:
    def test_secured_operation_without_auth_failure_response(self) -> None:
        (finding,) = only(run(spec({"/a": {"get": op(security=SECURED)}}, BEARER)), "security-responses-undocumented")
        assert finding.kind is FindingKind.RECOMMENDATION and finding.severity is Severity.LOW

    @pytest.mark.parametrize("status", ["401", "403", "4XX", "default"])
    def test_any_accepted_status_documents_it(self, status: str) -> None:
        responses = {"200": {"description": "ok"}, status: {"description": "no"}}
        assert (
            only(
                run(spec({"/a": {"get": op(security=SECURED, responses=responses)}}, BEARER)),
                "security-responses-undocumented",
            )
            == []
        )

    def test_unsecured_operations_are_not_checked(self) -> None:
        assert only(run(spec({"/a": {"get": op()}})), "security-responses-undocumented") == []

    def test_422_alone_does_not_count(self) -> None:
        responses = {"200": {"description": "ok"}, "422": {"description": "Validation Error"}}
        assert only(
            run(spec({"/a": {"get": op(security=SECURED, responses=responses)}}, BEARER)),
            "security-responses-undocumented",
        )


class TestOptionalAuthentication:
    """``security: [{scheme: []}, {}]`` makes authentication optional, so anonymous calls succeed."""

    SCHEMES = {"securitySchemes": {"jwt": {"type": "http", "scheme": "bearer"}}}

    def test_policy_flags_operations_that_allow_anonymous_access(self) -> None:
        document = spec({"/x": {"post": op(security=[{"jwt": []}, {}])}}, self.SCHEMES)
        report = run(document, {"policies": {"require-security": "mutating"}})
        (finding,) = only(report, "unauthenticated-operation")
        assert "anonymous" in finding.message and finding.evidence["optional_authentication"] is True

    def test_required_authentication_is_not_flagged(self) -> None:
        document = spec({"/x": {"post": op(security=[{"jwt": []}])}}, self.SCHEMES)
        assert only(run(document, {"policies": {"require-security": "mutating"}}), "unauthenticated-operation") == []
