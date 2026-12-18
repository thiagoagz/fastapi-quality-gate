"""Safe loading and navigation of OpenAPI documents.

Documents are **untrusted input**.  This module therefore:

* reads at most ``max_bytes`` bytes,
* parses JSON/YAML with safe loaders (no object construction, no tags),
* rejects duplicate mapping keys, ``NaN``/``Infinity`` and YAML timestamps,
* bounds nesting depth and *expanded* node count (YAML alias bombs),
* never follows a ``$ref`` that leaves the document.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml

from fastapi_quality_gate.errors import InputError
from fastapi_quality_gate.sourcemap import SourceMap, make_pointer

HTTP_METHODS: tuple[str, ...] = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
MUTATING_METHODS: frozenset[str] = frozenset({"post", "put", "patch", "delete"})
DEFAULT_MAX_INPUT_BYTES = 10 * 1024 * 1024
MAX_EXPANDED_NODES = 5_000_000
MAX_DEPTH = 100
_MAX_REF_HOPS = 32
_URL_PREFIX = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_SUPPORTED_VERSION = re.compile(r"^3\.[01](\.\d+)?(-.+)?$")


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class SourceInfo:
    """Where a document came from (for locations in reports)."""

    path: str | None
    text: str | None
    format: str | None  # "json" | "yaml" | None


class _StrictLoader(yaml.SafeLoader):
    """``SafeLoader`` that rejects duplicate keys and keeps dates as strings."""


_StrictLoader.yaml_implicit_resolvers = {
    first: [(tag, rx) for tag, rx in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def _construct_mapping(loader: _StrictLoader, node: yaml.MappingNode, deep: bool = False) -> Any:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            continue
        key = loader.construct_object(key_node, deep=True)
        try:
            duplicate = key in seen
        except TypeError:
            raise yaml.constructor.ConstructorError(None, None, "unhashable mapping key", key_node.start_mark) from None
        if duplicate:
            raise yaml.constructor.ConstructorError(None, None, f"duplicate mapping key {key!r}", key_node.start_mark)
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_StrictLoader.add_constructor("tag:yaml.org,2002:map", _construct_mapping)


def _stringify_keys(node: Any) -> Any:
    """Convert YAML integer keys (``200:``) to strings, in place and iteratively."""
    stack = [node]
    seen: set[int] = set()
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, dict):
            for key in [k for k in current if not isinstance(k, str)]:
                if isinstance(key, bool) or not isinstance(key, int):
                    raise InputError(f"mapping key {key!r} is not a string")
                current[str(key)] = current.pop(key)
            stack.extend(v for v in current.values() if isinstance(v, (dict, list)))
        elif isinstance(current, list):
            stack.extend(v for v in current if isinstance(v, (dict, list)))
    return node


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def _json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        seen: set[str] = set()
        for key, _ in pairs:
            if key in seen:
                raise ValueError(f"duplicate object key {key!r}")
            seen.add(key)
    return result


def check_tree(root: Any, *, max_nodes: int = MAX_EXPANDED_NODES, max_depth: int = MAX_DEPTH) -> None:
    """Reject cyclic, too deep or exponentially aliased structures.

    Runs in time linear in the number of *distinct* containers.  Shared
    containers (YAML aliases) are counted at their expanded size, which is what
    would be visited by a naive walker, so alias bombs are caught without being
    expanded.
    """
    if not isinstance(root, (dict, list)):
        return
    sizes: dict[int, int] = {}
    on_stack: set[int] = {id(root)}
    frames: list[list[Any]] = [[root, _children(root), 1]]
    while frames:
        frame = frames[-1]
        descended = False
        for child in frame[1]:
            if isinstance(child, (dict, list)):
                cid = id(child)
                if cid in on_stack:
                    raise InputError("document contains a reference cycle (YAML alias loop)")
                if cid in sizes:
                    frame[2] += sizes[cid]
                    if frame[2] > max_nodes:
                        raise InputError(_too_big(max_nodes))
                    continue
                if len(frames) >= max_depth:
                    raise InputError(f"document is nested deeper than {max_depth} levels")
                on_stack.add(cid)
                frames.append([child, _children(child), 1])
                descended = True
                break
            frame[2] += 1
        if descended:
            continue
        frames.pop()
        on_stack.discard(id(frame[0]))
        sizes[id(frame[0])] = frame[2]
        if frame[2] > max_nodes:
            raise InputError(_too_big(max_nodes))
        if frames:
            frames[-1][2] += frame[2]


def _too_big(limit: int) -> str:
    return f"document expands to more than {limit:,} nodes (possible alias bomb)"


def _children(node: Any) -> Iterator[Any]:
    return iter(node.values()) if isinstance(node, dict) else iter(node)


def parse_text(text: str, fmt: str, *, origin: str = "<input>") -> Any:
    """Parse JSON or YAML ``text``; raises :class:`InputError` on any problem."""
    try:
        if fmt == "json":
            data = json.loads(text, object_pairs_hook=_json_pairs, parse_constant=_reject_constant)
        else:
            data = _stringify_keys(yaml.load(text, Loader=_StrictLoader))  # noqa: S506 - safe subclass
    except json.JSONDecodeError as exc:
        raise InputError(f"{origin}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        problem = getattr(exc, "problem", None) or str(exc).splitlines()[0]
        raise InputError(f"{origin}: invalid YAML{where}: {problem}") from exc
    except ValueError as exc:
        raise InputError(f"{origin}: {exc}") from exc
    except RecursionError as exc:
        raise InputError(f"{origin}: document is nested too deeply") from exc
    check_tree(data)
    return data


def detect_format(path: str, text: str) -> str:
    """Pick ``"json"`` or ``"yaml"`` from the extension, falling back to content."""
    suffix = Path(path).suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix in {".yaml", ".yml"}:
        return "yaml"
    return "json" if text.lstrip().startswith("{") else "yaml"


def load_file(path: str | Path, *, max_bytes: int = DEFAULT_MAX_INPUT_BYTES) -> tuple[Any, SourceInfo]:
    """Read and parse an OpenAPI file; returns the data and its :class:`SourceInfo`."""
    raw = str(path)
    if _URL_PREFIX.match(raw) and not re.match(r"^[A-Za-z]:[\\/]", raw):
        raise InputError(
            f"{raw}: URLs are not supported; FQG never performs network requests. Download the document first."
        )
    file = Path(raw)
    try:
        if not file.is_file():
            raise InputError(f"{raw}: not a readable file")
        size = file.stat().st_size
        if size > max_bytes:
            raise InputError(
                f"{raw}: file is {size:,} bytes, above the {max_bytes:,}-byte limit (raise it with max-input-bytes)"
            )
        with file.open("rb") as handle:
            blob = handle.read(max_bytes + 1)
    except OSError as exc:
        raise InputError(f"{raw}: {exc.strerror or exc}") from exc
    if len(blob) > max_bytes:
        raise InputError(f"{raw}: file exceeds the {max_bytes:,}-byte limit")
    try:
        text = blob.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputError(f"{raw}: not valid UTF-8 ({exc.reason} at byte {exc.start})") from exc
    fmt = detect_format(raw, text)
    data = parse_text(text, fmt, origin=raw)
    return data, SourceInfo(path=raw, text=text, format=fmt)


# --------------------------------------------------------------------------
# Navigation
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Operation:
    """One HTTP operation of a path item."""

    path: str
    method: str  # lower-case
    node: Mapping[str, Any]
    path_item: Mapping[str, Any]
    pointer: str

    @property
    def operation_id(self) -> str | None:
        """The declared ``operationId`` if it is a string."""
        value = self.node.get("operationId")
        return value if isinstance(value, str) else None

    @property
    def label(self) -> str:
        """Human label such as ``GET /users/{id}``."""
        return f"{self.method.upper()} {self.path}"


@dataclass(frozen=True)
class Parameter:
    """A resolved parameter object together with where it was found."""

    name: str | None
    location: str | None  # the ``in`` field
    required: bool
    schema: Any
    node: Mapping[str, Any]
    pointer: str


# Keys whose *value* is a mapping from user-chosen names to objects.  Names such as
# ``default`` or ``example`` inside them must not be mistaken for keywords.
_NAME_MAPS = frozenset(
    {
        "properties",
        "patternProperties",
        "$defs",
        "definitions",
        "dependentSchemas",
        "schemas",
        "parameters",
        "responses",
        "headers",
        "content",
        "requestBodies",
        "securitySchemes",
        "callbacks",
        "links",
        "pathItems",
        "paths",
        "encoding",
        "webhooks",
    }
)
_VALUE_KEYS = frozenset({"example", "default", "const", "enum"})


def iter_refs(root: Any) -> Iterator[tuple[str, str]]:
    """Yield ``(pointer, $ref value)`` for every reference *keyword* in ``root``.

    The walker is structure-aware: it does not report ``$ref`` strings that are
    merely *values* (``example``, ``default``, ``enum``, ``const`` and example
    payloads), nor property names that happen to equal a keyword.
    """
    # state: 0 normal, 1 name map, 2 examples map (OpenAPI Example objects), 3 example object
    stack: list[tuple[Any, tuple[Any, ...] | None, int]] = [(root, None, 0)]
    while stack:
        node, link, state = stack.pop()
        children: list[tuple[Any, tuple[Any, ...], int]] = []
        if isinstance(node, dict):
            if state in (0, 3):
                ref = node.get("$ref")
                if isinstance(ref, str):
                    yield _materialize(link), ref
            for key, value in node.items():
                if not isinstance(value, (dict, list)) or not isinstance(key, str):
                    continue
                child_state = 0
                if state == 1:
                    child_state = 0
                elif state == 2:
                    child_state = 3
                elif (state == 3 and key == "value") or key in _VALUE_KEYS:
                    continue
                elif key in _NAME_MAPS and isinstance(value, dict):
                    child_state = 1
                elif key == "examples":
                    if isinstance(value, list):
                        continue
                    child_state = 2
                children.append((value, (key, link), child_state))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                if isinstance(value, (dict, list)):
                    children.append((value, (str(index), link), 0))
        stack.extend(reversed(children))


def _materialize(link: tuple[Any, ...] | None) -> str:
    tokens: list[str] = []
    while link is not None:
        tokens.append(link[0])
        link = link[1]
    tokens.reverse()
    return make_pointer(tokens)


class OpenAPIDocument:
    """Read-only convenience view over a parsed OpenAPI document."""

    def __init__(self, data: Mapping[str, Any], source: SourceInfo | None = None, *, name: str | None = None) -> None:
        self.data = data
        self.source = source or SourceInfo(path=None, text=None, format=None)
        self.name = name or self.source.path or "<openapi>"
        self._source_map: SourceMap | None = None

    # -- metadata ----------------------------------------------------------
    @cached_property
    def version(self) -> str:
        """Value of ``openapi`` (or ``swagger``); empty string if absent."""
        value = self.data.get("openapi", self.data.get("swagger"))
        return value if isinstance(value, str) else ""

    @property
    def is_supported(self) -> bool:
        """True for OpenAPI 3.0.x and 3.1.x."""
        return bool(_SUPPORTED_VERSION.match(self.version))

    @property
    def is_31(self) -> bool:
        """True for OpenAPI 3.1.x."""
        return self.version.startswith("3.1")

    @property
    def title(self) -> str | None:
        """``info.title`` when present and a string."""
        info = self.data.get("info")
        title = info.get("title") if isinstance(info, dict) else None
        return title if isinstance(title, str) else None

    @property
    def api_version(self) -> str | None:
        """``info.version`` when present and a string."""
        info = self.data.get("info")
        value = info.get("version") if isinstance(info, dict) else None
        return value if isinstance(value, str) else None

    # -- source positions --------------------------------------------------
    def position(self, pointer: str | None) -> tuple[int, int] | None:
        """Return ``(line, column)`` of ``pointer`` in the source text, if known."""
        if self.source.text is None or self.source.format is None:
            return None
        if self._source_map is None:
            self._source_map = SourceMap(self.source.text, self.source.format)
        return self._source_map.locate(pointer)

    # -- references --------------------------------------------------------
    def resolve_ref(self, ref: str) -> tuple[Any, str] | None:
        """Resolve a *local* reference; ``None`` if external or dangling."""
        if not ref.startswith("#"):
            return None
        fragment = ref[1:]
        if fragment == "":
            return self.data, ""
        if not fragment.startswith("/"):
            return None
        tokens = [unquote(token).replace("~1", "/").replace("~0", "~") for token in fragment[1:].split("/")]
        node: Any = self.data
        for token in tokens:
            if isinstance(node, dict) and token in node:
                node = node[token]
            elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
                node = node[int(token)]
            else:
                return None
        return node, make_pointer(tokens)

    def resolve(self, node: Any, pointer: str | None = None) -> tuple[Any, str | None]:
        """Follow ``$ref`` chains.  Returns ``(None, pointer)`` if unresolvable."""
        seen: set[str] = set()
        for _ in range(_MAX_REF_HOPS):
            if not (isinstance(node, dict) and isinstance(node.get("$ref"), str)):
                return node, pointer
            ref = node["$ref"]
            if ref in seen:
                return None, pointer
            seen.add(ref)
            target = self.resolve_ref(ref)
            if target is None:
                return None, pointer
            node, pointer = target
        return None, pointer

    @cached_property
    def refs(self) -> tuple[tuple[str, str], ...]:
        """All ``(pointer, $ref)`` pairs in the document."""
        return tuple(iter_refs(self.data))

    # -- paths and operations ---------------------------------------------
    @cached_property
    def paths(self) -> Mapping[str, Any]:
        """The ``paths`` object, or an empty mapping if absent/invalid."""
        value = self.data.get("paths")
        return value if isinstance(value, dict) else {}

    @cached_property
    def operations(self) -> tuple[Operation, ...]:
        """Every operation in document order."""
        found: list[Operation] = []
        for path, raw_item in self.paths.items():
            item, item_pointer = self.resolve(raw_item, make_pointer(["paths", path]))
            if not isinstance(item, dict):
                continue
            for method in HTTP_METHODS:
                node = item.get(method)
                if isinstance(node, dict):
                    pointer = f"{item_pointer}/{method}" if item_pointer is not None else ""
                    found.append(Operation(path, method, node, item, pointer))
        return tuple(found)

    def raw_parameters(self, container: Any, base_pointer: str) -> list[Parameter]:
        """Resolve a ``parameters`` list, *keeping* duplicates."""
        result: list[Parameter] = []
        if not isinstance(container, list):
            return result
        for index, raw in enumerate(container):
            node, pointer = self.resolve(raw, f"{base_pointer}/{index}")
            if not isinstance(node, dict):
                continue
            name = node.get("name") if isinstance(node.get("name"), str) else None
            loc = node.get("in") if isinstance(node.get("in"), str) else None
            result.append(
                Parameter(
                    name=name,
                    location=loc,
                    required=node.get("required") is True,
                    schema=node.get("schema"),
                    node=node,
                    pointer=pointer or f"{base_pointer}/{index}",
                )
            )
        return result

    def parameters(self, op: Operation) -> list[Parameter]:
        """Effective parameters: path-level ones overridden by operation-level ones."""
        merged: dict[tuple[str | None, str | None], Parameter] = {}
        item_pointer = op.pointer.rsplit("/", 1)[0]
        for param in self.raw_parameters(op.path_item.get("parameters"), f"{item_pointer}/parameters"):
            merged[(param.name, param.location)] = param
        for param in self.raw_parameters(op.node.get("parameters"), f"{op.pointer}/parameters"):
            merged[(param.name, param.location)] = param
        return list(merged.values())

    def security_requirements(self, op: Operation) -> tuple[list[Any] | None, str | None]:
        """Return ``(requirements, origin)`` where origin is operation/global/None.

        ``requirements == []`` with origin ``"operation"`` means the operation
        explicitly opts out of authentication.
        """
        if "security" in op.node:
            value = op.node["security"]
            return (value if isinstance(value, list) else []), "operation"
        if "security" in self.data:
            value = self.data["security"]
            return (value if isinstance(value, list) else []), "global"
        return None, None

    def effective_security(self, op: Operation) -> list[dict[str, list[str]]]:
        """Normalised, non-empty alternative requirement sets of an operation."""
        requirements, _ = self.security_requirements(op)
        return [
            {str(k): [str(s) for s in v] if isinstance(v, list) else [] for k, v in requirement.items()}
            for requirement in requirements or []
            if isinstance(requirement, dict) and requirement
        ]

    def allows_anonymous(self, op: Operation) -> bool:
        """True if ``security`` lists an empty requirement (``{}``), making authentication optional."""
        requirements, _ = self.security_requirements(op)
        return any(isinstance(r, dict) and not r for r in requirements or [])

    def response_items(self, op: Operation) -> list[tuple[str, Any, str | None]]:
        """Resolved ``(status, response object, pointer)`` triples of an operation."""
        responses = op.node.get("responses")
        out: list[tuple[str, Any, str | None]] = []
        if not isinstance(responses, dict):
            return out
        for status, raw in responses.items():
            node, pointer = self.resolve(raw, f"{op.pointer}/responses/{status}")
            if isinstance(node, dict):
                out.append((str(status), node, pointer))
        return out

    def request_body(self, op: Operation) -> tuple[Any, str | None]:
        """Resolved ``requestBody`` object and pointer (``(None, None)`` if absent)."""
        raw = op.node.get("requestBody")
        if raw is None:
            return None, None
        return self.resolve(raw, f"{op.pointer}/requestBody")


def path_template_vars(path: str) -> list[str]:
    """Return ``{name}`` template variable names of a path, in order."""
    return re.findall(r"\{([^{}]+)\}", path)


def normalize_template(path: str) -> str:
    """Replace every template variable by ``{}`` (two such paths are ambiguous)."""
    return re.sub(r"\{[^{}]+\}", "{}", path)
