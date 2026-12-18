"""Rules that need the live FastAPI application (``--app`` / ``analyze_app``).

They inspect configuration that does not exist in an OpenAPI file: hidden
routes, route order, CORS and debug mode.  Without an application they are
reported as *skipped*, never silently ignored.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator

from fastapi_quality_gate.appinfo import RouteInfo
from fastapi_quality_gate.context import AnalysisContext
from fastapi_quality_gate.models import Category, Finding, FindingKind, OptionSpec, RuleMeta, Scope, Severity
from fastapi_quality_gate.rules.base import Rule, matches_any

_PERMISSIVE_REGEX = frozenset({".*", ".+", "^.*$", "^.+$", "(.*)", r"https?://.*", r"^https?://.*$"})


class RouteNotInSchema(Rule):
    """Routes that exist at runtime but not in the OpenAPI document."""

    meta = RuleMeta(
        id="FQG111",
        slug="route-not-in-schema",
        name="Route missing from the contract",
        description="A route is reachable at runtime but absent from the OpenAPI document.",
        category=Category.QUALITY,
        default_severity=Severity.INFO,
        default_kind=FindingKind.UNVERIFIABLE,
        explanation=(
            "Routes with include_in_schema=False, plain Starlette routes and WebSocket routes "
            "never appear in OpenAPI. Whether that is intended (health checks, metrics, "
            "internal endpoints) cannot be decided automatically, but hidden routes are still "
            "reachable and are invisible to every contract tool, including FQG's other rules."
        ),
        suggestion="Document the route, or list its path under this rule's 'allow-paths' option.",
        scope=Scope.APP,
        requires_app=True,
        options={"allow-paths": OptionSpec("list[str]", [], "Globs of paths that are intentionally undocumented.")},
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        assert ctx.app is not None
        allow = ctx.option(self.meta, "allow-paths")
        for route in ctx.app.routes:
            if route.kind == "mount" or route.is_builtin_docs or matches_any(route.path, allow):
                continue
            if route.kind == "api" and route.include_in_schema:
                continue
            reason = {
                "api": "include_in_schema=False",
                "route": "plain Starlette route (never in OpenAPI)",
                "websocket": "WebSocket route (not representable in OpenAPI)",
            }[route.kind]
            methods = ",".join(m.upper() for m in route.methods) or "WS"
            yield ctx.finding(
                self.meta,
                f"{methods} {route.path} is reachable but not in the OpenAPI document ({reason}).",
                location=ctx.route_location(route),
                evidence={"path": route.path, "methods": list(route.methods), "reason": reason},
            )


class MountedAppNotAnalyzed(Rule):
    """Sub-applications mounted into the app."""

    meta = RuleMeta(
        id="FQG112",
        slug="mounted-app-not-analyzed",
        name="Mounted application not analysed",
        description="A sub-application is mounted; its routes are not part of this OpenAPI document.",
        category=Category.QUALITY,
        default_severity=Severity.INFO,
        default_kind=FindingKind.UNVERIFIABLE,
        explanation=(
            "FastAPI does not merge the OpenAPI documents of mounted sub-applications into the "
            "parent's. Their routes are therefore outside this analysis."
        ),
        suggestion="Analyse the mounted application separately (fqg check --app module:sub_app).",
        scope=Scope.APP,
        requires_app=True,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        assert ctx.app is not None
        for route in ctx.app.routes:
            if route.kind == "mount":
                yield ctx.finding(
                    self.meta,
                    f"Sub-application mounted at {route.path!r} ({route.name}) is not analysed.",
                    location=ctx.route_location(route),
                    evidence={"mount": route.path},
                )


class ShadowedRoute(Rule):
    """A route that can never be reached because an earlier route matches first."""

    meta = RuleMeta(
        id="FQG113",
        slug="shadowed-route",
        name="Shadowed route",
        description="An earlier route with the same method always matches before this static route.",
        category=Category.QUALITY,
        default_severity=Severity.HIGH,
        default_kind=FindingKind.DEFECT,
        explanation=(
            "Starlette tries routes in registration order and the first full match wins. A "
            "route such as '/users/{user_id}' registered before '/users/me' captures 'me', so "
            "the second handler is dead code. This is checked with the application's own "
            "compiled path matchers, so path converters (e.g. {id:int}) are honoured."
        ),
        suggestion=(
            "Register the static route before the parametrised one, or give the parameter a converter such as {id:int}."
        ),
        scope=Scope.APP,
        requires_app=True,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        assert ctx.app is not None
        # For every HTTP method keep earlier *parametrised* routes bucketed by segment count
        # (routes using the {x:path} converter can span segments and live in a separate list).
        buckets: dict[tuple[str, int], list[RouteInfo]] = defaultdict(list)
        spanning: dict[str, list[RouteInfo]] = defaultdict(list)
        statics: dict[tuple[str, str], RouteInfo] = {}
        for route in ctx.app.routes:
            if route.kind != "api":
                continue
            is_static = "{" not in route.raw_path
            for method in route.methods:
                if is_static:
                    earlier = statics.get((method, route.path))
                    if earlier is not None:
                        yield self._finding(ctx, route, earlier, method)
                        continue
                    candidates = [*buckets[(method, route.path.count("/"))], *spanning[method]]
                    for candidate in candidates:
                        if candidate.regex is not None and candidate.regex.match(route.path):
                            yield self._finding(ctx, route, candidate, method)
                            break
                    else:
                        statics[(method, route.path)] = route
                elif re.search(r"\{[^}]*:path\}", route.raw_path):
                    spanning[method].append(route)
                else:
                    buckets[(method, route.path.count("/"))].append(route)

    def _finding(self, ctx: AnalysisContext, route: RouteInfo, shadow: RouteInfo, method: str) -> Finding:
        return ctx.finding(
            self.meta,
            f"{method.upper()} {route.path} is unreachable: {shadow.raw_path or shadow.path} "
            f"({shadow.handler or shadow.name}) is registered first and matches it.",
            location=ctx.route_location(route),
            evidence={
                "route": route.path,
                "shadowed_by": shadow.raw_path or shadow.path,
                "shadowed_by_handler": shadow.handler,
                "method": method,
            },
        )


class PermissiveCors(Rule):
    """CORS configured to trust every origin."""

    meta = RuleMeta(
        id="FQG207",
        slug="permissive-cors",
        name="Permissive CORS configuration",
        description="CORSMiddleware accepts every origin, possibly together with credentials.",
        category=Category.SECURITY,
        default_severity=Severity.HIGH,
        default_kind=FindingKind.WARNING,
        explanation=(
            "With allow_origins=['*'] (or a match-everything allow_origin_regex) AND "
            "allow_credentials=True, Starlette reflects the request Origin together with "
            "Access-Control-Allow-Credentials: true (Starlette 1.x does so for every request; "
            "0.46/0.50, the oldest versions tested here, only when the request carries a Cookie "
            "header), so any website can make credentialed "
            "requests and read the responses. That only matters when the API relies on ambient "
            "credentials such as cookies; token-in-header APIs are less exposed, hence WARNING. "
            "A bare wildcard without credentials is a LOW recommendation for non-public APIs."
        ),
        suggestion="List the exact trusted origins in allow_origins and keep allow_credentials=True only if needed.",
        scope=Scope.APP,
        requires_app=True,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        assert ctx.app is not None
        for cors in ctx.app.cors:
            wildcard = "*" in cors.allow_origins
            permissive_regex = (cors.allow_origin_regex or "").strip() in _PERMISSIVE_REGEX
            if not (wildcard or permissive_regex):
                continue
            evidence = {
                "allow_origins": list(cors.allow_origins),
                "allow_origin_regex": cors.allow_origin_regex,
                "allow_credentials": cors.allow_credentials,
            }
            if cors.allow_credentials:
                yield ctx.finding(
                    self.meta,
                    "CORS trusts every origin with allow_credentials=True: any website can make "
                    "credentialed cross-origin requests and read the responses.",
                    location=ctx.app_location(cors.line),
                    evidence=evidence,
                )
            else:
                yield ctx.finding(
                    self.meta,
                    "CORS allows every origin (allow_origins=['*']). Fine for a public API; "
                    "review it for anything that is not.",
                    severity=Severity.LOW,
                    kind=FindingKind.RECOMMENDATION,
                    location=ctx.app_location(cors.line),
                    evidence=evidence,
                )


class DebugEnabled(Rule):
    """``debug=True`` on the application."""

    meta = RuleMeta(
        id="FQG208",
        slug="debug-enabled",
        name="Debug mode enabled",
        description="The application object has debug=True.",
        category=Category.SECURITY,
        default_severity=Severity.MEDIUM,
        default_kind=FindingKind.WARNING,
        explanation=(
            "In debug mode Starlette returns full tracebacks (source, local paths, sometimes "
            "secrets) to clients on unhandled errors. The flag is read from the object that "
            "was imported for this analysis; production may be configured differently."
        ),
        suggestion="Drive debug from an environment setting and make sure it is off in production.",
        scope=Scope.APP,
        requires_app=True,
    )

    def check(self, ctx: AnalysisContext) -> Iterator[Finding]:
        assert ctx.app is not None
        if ctx.app.debug:
            yield ctx.finding(
                self.meta,
                "The application was created with debug=True.",
                location=ctx.app_location(ctx.app.debug_line),
                evidence={"debug": True},
            )
