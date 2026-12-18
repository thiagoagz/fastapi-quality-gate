"""FastAPI integration.

Uses only the public surface of FastAPI/Starlette: ``app.openapi()``,
``app.routes``, ``app.user_middleware`` and ``app.debug``.  Nothing here imports
FastAPI at module import time, so ``fastapi_quality_gate`` stays usable
without it.

.. warning::
   :func:`load_app` **imports user code**.  Importing a Python module runs its
   top-level statements, with the full privileges of the current process.  FQG
   cannot sandbox that.  Only analyse applications you trust, or analyse their
   exported OpenAPI document instead (``fqg check --openapi openapi.json``).
"""

from __future__ import annotations

import ast
import importlib
import inspect
import os
import re
import sys
import warnings
from dataclasses import replace
from pathlib import Path
from typing import Any

from fastapi_quality_gate.appinfo import AppInfo, CorsInfo, RouteInfo
from fastapi_quality_gate.errors import AppLoadError

_IMPORT_STRING = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$"
)
_CORS_POSITIONAL = ("allow_origins", "allow_methods", "allow_headers", "allow_credentials", "allow_origin_regex")


def load_app(import_string: str, *, app_dir: str | None = None, factory: bool = False) -> object:
    """Import ``"package.module:attribute"`` and return the object.

    Args:
        import_string: ``module:attr`` (the attribute may be dotted).
        app_dir: Directory prepended to ``sys.path`` while importing
            (like ``uvicorn --app-dir``); defaults to the current directory.
        factory: Call the attribute with no arguments to obtain the application.

    Raises:
        AppLoadError: invalid string, import failure or missing attribute.
    """
    if not _IMPORT_STRING.match(import_string):
        raise AppLoadError(f"{import_string!r} is not a valid import string; expected 'package.module:attribute'")
    module_name, _, attribute = import_string.partition(":")
    path_entry = app_dir if app_dir is not None else "."
    sys.path.insert(0, path_entry)
    try:
        module = importlib.import_module(module_name)
    except BaseException as exc:  # user code may raise anything, including SystemExit
        if isinstance(exc, KeyboardInterrupt):
            raise
        raise AppLoadError(f"could not import module {module_name!r}: {type(exc).__name__}: {exc}") from exc
    finally:
        if sys.path and sys.path[0] == path_entry:
            sys.path.pop(0)
    obj: Any = module
    for part in attribute.split("."):
        try:
            obj = getattr(obj, part)
        except AttributeError:
            raise AppLoadError(f"module {module_name!r} has no attribute {attribute!r}") from None
    if factory:
        try:
            obj = obj()
        except Exception as exc:
            raise AppLoadError(f"application factory {import_string!r} failed: {type(exc).__name__}: {exc}") from exc
    return obj


def inspect_app(app: object, *, import_string: str | None = None) -> tuple[dict[str, Any], AppInfo]:
    """Return ``(openapi_schema, AppInfo)`` for a FastAPI application object."""
    openapi = getattr(app, "openapi", None)
    if not callable(openapi) or not hasattr(app, "routes"):
        raise AppLoadError(
            f"{import_string or type(app).__name__} is not a FastAPI application "
            "(it has no callable 'openapi' and 'routes')"
        )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        try:
            schema = openapi()
        except Exception as exc:
            raise AppLoadError(f"app.openapi() failed: {type(exc).__name__}: {exc}") from exc
    if not isinstance(schema, dict):
        raise AppLoadError("app.openapi() did not return a dictionary")
    raw_info = schema.get("info")
    info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
    docs_paths: set[str] = {
        value
        for attr in ("openapi_url", "docs_url", "redoc_url", "swagger_ui_oauth2_redirect_url")
        if isinstance(value := getattr(app, attr, None), str)
    }
    module_file = _module_file(import_string)
    debug_line, cors_lines = _source_lines(module_file)
    cors = _cors(getattr(app, "user_middleware", ()))
    if len(cors) == 1 and len(cors_lines) == 1:
        cors = [replace(cors[0], line=cors_lines[0])]  # ambiguous otherwise: leave the line unknown
    app_info = AppInfo(
        title=str(info.get("title", getattr(app, "title", "FastAPI"))),
        version=str(info.get("version", getattr(app, "version", ""))),
        debug=getattr(app, "debug", False) is True,
        routes=tuple(_routes(getattr(app, "routes", ()), docs_paths)),
        cors=tuple(cors),
        import_string=import_string,
        module_file=module_file,
        debug_line=debug_line,
        warnings=tuple(str(w.message) for w in caught),
    )
    return schema, app_info


_MAX_SOURCE_BYTES = 2 * 1024 * 1024


def _name_of(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _source_lines(module_file: str | None) -> tuple[int | None, list[int]]:
    """Find ``debug=`` and CORS registrations by *parsing* (never executing) the module source.

    Returns ``(debug_line, cors_lines)``. This is a best-effort locator: it only recognises direct
    ``FastAPI(..., debug=...)``, ``<app>.add_middleware(CORSMiddleware, ...)`` and
    ``Middleware(CORSMiddleware, ...)`` calls in the module that defines the application.
    """
    if not module_file:
        return None, []
    try:
        path = Path(module_file)
        if path.stat().st_size > _MAX_SOURCE_BYTES:
            return None, []
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, ValueError, UnicodeDecodeError, RecursionError):
        return None, []
    debug_line: int | None = None
    cors_lines: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = _name_of(node.func)
        if callee == "FastAPI":
            for keyword in node.keywords:
                if keyword.arg == "debug" and debug_line is None:
                    debug_line = keyword.value.lineno
        elif callee in {"add_middleware", "Middleware"}:
            first = (
                node.args[0]
                if node.args
                else next((k.value for k in node.keywords if k.arg in {"middleware_class", "cls"}), None)
            )
            if first is not None and _name_of(first) == "CORSMiddleware":
                cors_lines.append(node.lineno)
    return debug_line, sorted(cors_lines)


def _module_file(import_string: str | None) -> str | None:
    if not import_string or ":" not in import_string:
        return None
    module = sys.modules.get(import_string.partition(":")[0])
    file = getattr(module, "__file__", None)
    return os.path.normpath(os.path.abspath(file)) if isinstance(file, str) else None


def _handler_source(endpoint: Any) -> tuple[str | None, str | None, int | None]:
    if endpoint is None:
        return None, None, None
    target = inspect.unwrap(endpoint) if callable(endpoint) else endpoint
    module = getattr(target, "__module__", None)
    qualname = getattr(target, "__qualname__", getattr(target, "__name__", None))
    handler = f"{module}.{qualname}" if module and qualname else qualname
    try:
        file = inspect.getsourcefile(target)
        line = inspect.getsourcelines(target)[1] if file else None
    except (OSError, TypeError):
        file, line = None, None
    return handler, os.path.normpath(os.path.abspath(file)) if file else None, line


def _routes(routes: Any, docs_paths: set[str]) -> list[RouteInfo]:
    result: list[RouteInfo] = []
    for route in routes:
        kind_name = type(route).__name__
        raw_path = str(getattr(route, "path", ""))
        path = str(getattr(route, "path_format", raw_path))
        name = str(getattr(route, "name", "") or kind_name)
        if kind_name in {"Mount", "Host"}:
            result.append(
                RouteInfo(
                    path=raw_path, methods=(), kind="mount", name=name, include_in_schema=False, raw_path=raw_path
                )
            )
            continue
        endpoint = getattr(route, "endpoint", None)
        handler, file, line = _handler_source(endpoint)
        if "WebSocket" in kind_name:
            result.append(
                RouteInfo(
                    path=path,
                    methods=(),
                    kind="websocket",
                    name=name,
                    include_in_schema=False,
                    handler=handler,
                    file=file,
                    line=line,
                    raw_path=raw_path,
                )
            )
            continue
        methods = sorted(m.lower() for m in (getattr(route, "methods", None) or ()))
        if "get" in methods and "head" in methods and kind_name != "APIRoute":
            methods.remove("head")  # Starlette adds HEAD to GET routes automatically
        kind = "api" if kind_name == "APIRoute" or hasattr(route, "response_model") else "route"
        regex = getattr(route, "path_regex", None)
        result.append(
            RouteInfo(
                path=path,
                methods=tuple(methods),
                kind=kind,
                name=name,
                include_in_schema=bool(getattr(route, "include_in_schema", True)),
                handler=handler,
                file=file,
                line=line,
                regex=regex if isinstance(regex, re.Pattern) else None,
                is_builtin_docs=kind == "route" and raw_path in docs_paths,
                raw_path=raw_path,
            )
        )
    return result


def _as_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(v) for v in value)


def _cors(middleware: Any) -> list[CorsInfo]:
    result: list[CorsInfo] = []
    for entry in middleware:
        cls = getattr(entry, "cls", None)
        if not any(c.__name__ == "CORSMiddleware" for c in getattr(cls, "__mro__", ())):
            continue
        options: dict[str, Any] = dict(getattr(entry, "kwargs", None) or getattr(entry, "options", None) or {})
        for name, value in zip(_CORS_POSITIONAL, getattr(entry, "args", ()) or (), strict=False):
            options.setdefault(name, value)
        regex = options.get("allow_origin_regex")
        result.append(
            CorsInfo(
                allow_origins=_as_tuple(options.get("allow_origins")),
                allow_origin_regex=regex if isinstance(regex, str) else None,
                allow_credentials=options.get("allow_credentials", False) is True,
                allow_methods=_as_tuple(options.get("allow_methods", ("GET",))),
                allow_headers=_as_tuple(options.get("allow_headers")),
            )
        )
    return result
