"""Pointer -> line/column mapping."""

from __future__ import annotations

import json

from fastapi_quality_gate.sourcemap import SourceMap, make_pointer
from helpers import op, spec

DOC = spec({"/users/{id}": {"get": op(operationId="read"), "post": op()}, "/a~b": {"get": op()}})


def test_make_pointer_escapes_tokens() -> None:
    assert make_pointer(["paths", "/a~b", "get"]) == "/paths/~1a~0b/get"
    assert make_pointer([]) == ""


def test_json_object_keys_are_located() -> None:
    text = json.dumps(DOC, indent=2)
    lines = text.splitlines()
    sm = SourceMap(text, "json")
    line, col = sm.locate("/paths/~1users~1{id}/get")  # type: ignore[misc]
    assert '"get"' in lines[line - 1]
    assert col == lines[line - 1].index('"get"') + 1
    line, _ = sm.locate("/paths/~1users~1{id}/get/operationId")  # type: ignore[misc]
    assert '"operationId"' in lines[line - 1]
    line, _ = sm.locate("/paths/~1a~0b")  # type: ignore[misc]
    assert '"/a~b"' in lines[line - 1]


def test_json_array_items_are_located() -> None:
    text = json.dumps({"a": [{"x": 1}, {"y": 2}]}, indent=2)
    sm = SourceMap(text, "json")
    line, _ = sm.locate("/a/1")  # type: ignore[misc]
    assert text.splitlines()[line - 1].strip() == "{"
    line, _ = sm.locate("/a/1/y")  # type: ignore[misc]
    assert '"y"' in text.splitlines()[line - 1]


def test_strings_containing_structure_characters_do_not_confuse_the_scanner() -> None:
    text = json.dumps({"a": '}{[],:"', "b": {"c": 1}}, indent=2)
    sm = SourceMap(text, "json")
    line, _ = sm.locate("/b/c")  # type: ignore[misc]
    assert '"c"' in text.splitlines()[line - 1]


def test_unknown_pointer_falls_back_to_nearest_ancestor() -> None:
    text = json.dumps(DOC, indent=2)
    sm = SourceMap(text, "json")
    assert sm.locate("/paths/~1users~1{id}/get/nope/deeper") == sm.locate("/paths/~1users~1{id}/get")
    assert sm.locate("/definitely/missing") == (1, 1)


def test_yaml_positions() -> None:
    text = "openapi: 3.1.0\npaths:\n  /a:\n    get:\n      responses:\n        '200': {description: ok}\n"
    sm = SourceMap(text, "yaml")
    assert sm.locate("/paths/~1a/get") == (4, 5)
    assert sm.locate("/paths/~1a/get/responses")[0] == 5  # type: ignore[index]


def test_pointer_none_and_garbled_input_are_safe() -> None:
    assert SourceMap("{", "json").locate(None) is None
    assert SourceMap("a: [", "yaml").locate("/a") == (1, 1)
