"""Framework-neutral description of a running FastAPI application.

The FastAPI integration (:mod:`fastapi_quality_gate.integrations.fastapi`)
fills these dataclasses from public attributes of the application object.
Rules only ever see this data, never the framework, which keeps them testable
without importing FastAPI.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class RouteInfo:
    """One entry of ``app.routes`` (flattened)."""

    path: str
    """Path as it appears in OpenAPI (``/items/{id}``; converters stripped)."""
    methods: tuple[str, ...]
    """Lower-case HTTP methods; empty for websocket routes and mounts."""
    kind: str
    """``"api"`` (FastAPI route), ``"route"`` (plain Starlette route),
    ``"websocket"`` or ``"mount"``."""
    name: str
    include_in_schema: bool
    handler: str | None = None
    file: str | None = None
    line: int | None = None
    regex: re.Pattern[str] | None = None
    """Compiled path matcher of the route (Starlette's ``path_regex``)."""
    is_builtin_docs: bool = False
    """True for the routes FastAPI adds itself (``/docs``, ``/redoc``, ``/openapi.json``)."""
    raw_path: str = ""
    """Path as registered, including Starlette converters (``/items/{id:int}``)."""


@dataclass(frozen=True)
class CorsInfo:
    """Arguments of a ``CORSMiddleware`` registration (defaults filled in)."""

    allow_origins: tuple[str, ...] = ()
    allow_origin_regex: str | None = None
    allow_credentials: bool = False
    allow_methods: tuple[str, ...] = ("GET",)
    allow_headers: tuple[str, ...] = ()
    line: int | None = None
    """Line of the registration in the application's module, when it could be found unambiguously."""


@dataclass(frozen=True)
class AppInfo:
    """What the rules may know about the live application."""

    title: str
    version: str
    debug: bool
    routes: tuple[RouteInfo, ...] = ()
    cors: tuple[CorsInfo, ...] = ()
    import_string: str | None = None
    module_file: str | None = None
    """Source file of the module the application was imported from."""
    debug_line: int | None = None
    """Line of ``debug=...`` in the ``FastAPI(...)`` call of ``module_file``, when found."""
    warnings: tuple[str, ...] = field(default_factory=tuple)
    """Python warnings captured while generating the OpenAPI schema."""

    def handler_for(self, method: str | None, path: str) -> RouteInfo | None:
        """Return the API route that produced ``METHOD path`` (any method if ``None``)."""
        wanted = method.lower() if method else None
        for route in self.routes:
            if route.kind == "api" and route.path == path and (wanted is None or wanted in route.methods):
                return route
        return None
