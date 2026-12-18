"""Map JSON Pointers to line/column positions in JSON and YAML source text.

The OpenAPI document is parsed with the standard parsers (which discard
positions).  When a finding needs a physical location we scan the *text* a
second time, lazily, only for pointers up to :data:`MAX_DEPTH` levels deep.
Deeper pointers fall back to their nearest recorded ancestor.
"""

from __future__ import annotations

import bisect
import json
import re
from typing import Any

import yaml

MAX_DEPTH = 10
"""Pointer depth recorded; ``/paths/{p}/{m}/responses/{c}/content/{t}/schema`` is 8."""

_JSON_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[{}\[\]:,]|[^\s{}\[\]:,"]+')


def escape_token(token: str) -> str:
    """Escape one reference token per RFC 6901."""
    return token.replace("~", "~0").replace("/", "~1")


def make_pointer(tokens: list[str] | tuple[str, ...]) -> str:
    """Join tokens into a JSON Pointer (``""`` is the document root)."""
    return "".join("/" + escape_token(t) for t in tokens)


class SourceMap:
    """Lazy pointer -> ``(line, column)`` index for one source text (1-based)."""

    def __init__(self, text: str, fmt: str) -> None:
        self._text = text
        self._fmt = fmt
        self._index: dict[str, tuple[int, int]] | None = None

    def locate(self, pointer: str | None) -> tuple[int, int] | None:
        """Return the position of ``pointer`` or of its nearest ancestor."""
        if pointer is None:
            return None
        if self._index is None:
            self._index = self._build()
        tokens = pointer.split("/")
        while True:
            candidate = "/".join(tokens)
            if candidate in self._index:
                return self._index[candidate]
            if len(tokens) <= 1:
                return self._index.get("")
            tokens.pop()

    def _build(self) -> dict[str, tuple[int, int]]:
        try:
            if self._fmt == "json":
                return _scan_json(self._text)
            return _scan_yaml(self._text)
        except (yaml.YAMLError, ValueError, RecursionError):
            return {"": (1, 1)}


def _scan_json(text: str) -> dict[str, tuple[int, int]]:
    """Single pass over JSON text recording key/array-item positions."""
    newlines = [i for i, ch in enumerate(text) if ch == "\n"]

    def pos(offset: int) -> tuple[int, int]:
        line = bisect.bisect_left(newlines, offset)
        start = newlines[line - 1] + 1 if line else 0
        return line + 1, offset - start + 1

    out: dict[str, tuple[int, int]] = {"": (1, 1)}
    path: list[str] = []
    # Frames: ["o", expecting_key] for objects, ["a", index, need_record] for arrays.
    stack: list[list[Any]] = []
    for match in _JSON_TOKEN.finditer(text):
        tok = match.group()
        head = tok[0]
        top = stack[-1] if stack else None
        if head == "{" or head == "[":
            if top is not None and top[0] == "a" and top[2]:
                top[2] = False
                if len(path) <= MAX_DEPTH:
                    out[make_pointer(path)] = pos(match.start())
            stack.append(["o", True] if head == "{" else ["a", 0, True])
            path.append("" if head == "{" else "0")
        elif head == "}" or head == "]":
            if stack:
                stack.pop()
                path.pop()
        elif head == ",":
            if top is not None:
                if top[0] == "o":
                    top[1] = True
                else:
                    top[1] += 1
                    top[2] = True
                    path[-1] = str(top[1])
        elif head == ":":
            continue
        elif top is not None and top[0] == "o" and top[1] and head == '"':
            top[1] = False
            key = json.loads(tok)
            path[-1] = key
            if len(path) <= MAX_DEPTH:
                out[make_pointer(path)] = pos(match.start())
        elif top is not None and top[0] == "a" and top[2]:
            top[2] = False
            if len(path) <= MAX_DEPTH:
                out[make_pointer(path)] = pos(match.start())
    return out


def _scan_yaml(text: str) -> dict[str, tuple[int, int]]:
    """Walk the composed YAML node graph (no construction) recording positions."""
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    out: dict[str, tuple[int, int]] = {"": (1, 1)}
    if root is None:
        return out
    budget = 2_000_000
    stack: list[tuple[yaml.Node, list[str]]] = [(root, [])]
    while stack and budget > 0:
        node, path = stack.pop()
        if len(path) >= MAX_DEPTH:
            continue
        if isinstance(node, yaml.MappingNode):
            for key_node, value_node in node.value:
                budget -= 1
                if not isinstance(key_node, yaml.ScalarNode):
                    continue
                child = [*path, str(key_node.value)]
                mark = key_node.start_mark
                out.setdefault(make_pointer(child), (mark.line + 1, mark.column + 1))
                stack.append((value_node, child))
        elif isinstance(node, yaml.SequenceNode):
            for index, item in enumerate(node.value):
                budget -= 1
                child = [*path, str(index)]
                mark = item.start_mark
                out.setdefault(make_pointer(child), (mark.line + 1, mark.column + 1))
                stack.append((item, child))
    return out
