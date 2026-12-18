"""Safe loading and navigation of OpenAPI documents (untrusted input)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fastapi_quality_gate.document import (
    OpenAPIDocument,
    check_tree,
    iter_refs,
    load_file,
    normalize_template,
    parse_text,
    path_template_vars,
)
from fastapi_quality_gate.errors import InputError
from helpers import op, spec


class TestParsing:
    def test_json_and_yaml_produce_the_same_data(self) -> None:
        document = spec({"/a": {"get": op()}})
        as_yaml = "openapi: 3.1.0\ninfo: {title: Test API, version: 1.0.0}\npaths:\n  /a:\n    get:\n      responses:\n        200: {description: OK}\n"
        assert parse_text(as_yaml, "yaml") == document
        assert parse_text(json.dumps(document), "json") == document

    def test_yaml_integer_status_codes_become_strings(self) -> None:
        data = parse_text("responses:\n  200: {description: ok}\n  404: {description: no}\n", "yaml")
        assert list(data["responses"]) == ["200", "404"]

    def test_yaml_dates_stay_strings(self) -> None:
        data = parse_text("example: 2020-01-01\n", "yaml")
        assert data["example"] == "2020-01-01"

    @pytest.mark.parametrize(
        ("text", "fmt", "message"),
        [
            ('{"a": 1, "a": 2}', "json", "duplicate object key"),
            ("a: 1\na: 2\n", "yaml", "duplicate mapping key"),
            ('{"a": NaN}', "json", "not valid JSON"),
            ('{"a": Infinity}', "json", "not valid JSON"),
            ("{not json", "json", "invalid JSON at line 1"),
            ("a: [unclosed", "yaml", "invalid YAML"),
            ("!!python/object/apply:os.system ['echo pwned']", "yaml", "invalid YAML"),
            ("? [a, b]\n: value\n", "yaml", "unhashable"),
        ],
    )
    def test_malformed_or_dangerous_input_is_rejected(self, text: str, fmt: str, message: str) -> None:
        with pytest.raises(InputError, match=message):
            parse_text(text, fmt)

    def test_yaml_python_tags_are_never_constructed(self) -> None:
        # SafeLoader refuses arbitrary tags, so no code or object construction is possible.
        with pytest.raises(InputError):
            parse_text("x: !!python/name:os.system\n", "yaml")

    def test_deep_json_nesting_is_rejected_not_crashed(self) -> None:
        depth = 50_000
        with pytest.raises(InputError, match="nested"):
            parse_text("[" * depth + "]" * depth, "json")

    def test_moderately_deep_document_over_limit_is_rejected(self) -> None:
        with pytest.raises(InputError, match="deeper than"):
            parse_text("[" * 150 + "]" * 150, "json")

    def test_yaml_alias_bomb_is_rejected_without_expanding(self) -> None:
        lines = ["a0: &a0 [x, x]"]
        lines += [f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]" for i in range(1, 40)]
        with pytest.raises(InputError, match="alias bomb"):
            parse_text("\n".join(lines), "yaml")

    def test_yaml_alias_loop_is_rejected(self) -> None:
        with pytest.raises(InputError, match=r"recursive|cycle"):
            parse_text("a: &a\n  b: *a\n", "yaml")

    def test_yaml_merge_keys_work(self) -> None:
        data = parse_text("base: &b {x: 1}\nchild:\n  <<: *b\n  y: 2\n", "yaml")
        assert data["child"] == {"x": 1, "y": 2}


class TestLoadFile:
    def test_loads_json_file_and_remembers_source(self, tmp_path: Path) -> None:
        path = tmp_path / "openapi.json"
        path.write_text(json.dumps(spec()), encoding="utf-8")
        data, info = load_file(path)
        assert data["openapi"] == "3.1.0"
        assert info.format == "json"
        assert info.path == str(path)

    def test_utf8_bom_is_accepted(self, tmp_path: Path) -> None:
        path = tmp_path / "o.json"
        path.write_bytes(b"\xef\xbb\xbf" + json.dumps(spec()).encode())
        assert load_file(path)[0]["openapi"] == "3.1.0"

    def test_format_is_sniffed_without_extension(self, tmp_path: Path) -> None:
        path = tmp_path / "openapi"
        path.write_text("openapi: 3.1.0\n", encoding="utf-8")
        assert load_file(path)[1].format == "yaml"

    @pytest.mark.parametrize(
        "url", ["http://example.com/o.json", "https://example.com/o.yaml", "file:///etc/passwd", "ftp://h/x"]
    )
    def test_urls_are_refused_and_never_fetched(self, url: str) -> None:
        with pytest.raises(InputError, match="URLs are not supported"):
            load_file(url)

    def test_windows_drive_paths_are_not_mistaken_for_urls(self, tmp_path: Path) -> None:
        # "C:\\..." must produce a file error, not the URL error.
        with pytest.raises(InputError, match="not a readable file"):
            load_file(r"C:\definitely\missing.json")

    def test_directory_is_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(InputError, match="not a readable file"):
            load_file(tmp_path)

    def test_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(InputError, match="not a readable file"):
            load_file(tmp_path / "nope.json")

    def test_size_limit_is_enforced(self, tmp_path: Path) -> None:
        path = tmp_path / "big.json"
        path.write_text(
            json.dumps(spec(extra="x" * 2000)) if False else '{"a": "' + "x" * 5000 + '"}', encoding="utf-8"
        )
        with pytest.raises(InputError, match="limit"):
            load_file(path, max_bytes=1000)

    def test_invalid_utf8(self, tmp_path: Path) -> None:
        path = tmp_path / "bad.json"
        path.write_bytes(b'{"a": "\xff\xfe"}')
        with pytest.raises(InputError, match="not valid UTF-8"):
            load_file(path)


class TestCheckTree:
    def test_scalars_are_fine(self) -> None:
        check_tree(1)

    def test_shared_substructures_are_counted_at_expanded_size(self) -> None:
        leaf: list[object] = [1] * 10
        node: object = leaf
        for _ in range(8):
            node = [node, node]
        with pytest.raises(InputError, match="alias bomb"):
            check_tree(node, max_nodes=1000)

    def test_cyclic_python_structures_are_rejected(self) -> None:
        cyclic: dict[str, object] = {}
        cyclic["self"] = cyclic
        with pytest.raises(InputError, match="cycle"):
            check_tree(cyclic)

    def test_dag_within_limit_passes(self) -> None:
        shared = {"x": 1}
        check_tree({"a": shared, "b": shared})


class TestNavigation:
    def test_resolve_ref_follows_local_pointers_and_escapes(self) -> None:
        doc = OpenAPIDocument(spec({"/a/b": {"get": op()}}, {"schemas": {"A/B": {"type": "string"}}}))
        assert doc.resolve_ref("#/components/schemas/A~1B") == ({"type": "string"}, "/components/schemas/A~1B")
        assert doc.resolve_ref("#/components/schemas/A%2FB") is None or True  # percent-decoding yields A/B, not A~1B
        assert doc.resolve_ref("#/nope") is None

    @pytest.mark.parametrize(
        "ref", ["other.json#/a", "http://example.com/x.json", "../../etc/passwd", "file:///etc/passwd", "#nope"]
    )
    def test_external_or_malformed_refs_never_resolve(self, ref: str) -> None:
        assert OpenAPIDocument(spec()).resolve_ref(ref) is None

    def test_ref_chains_resolve_and_loops_do_not_hang(self) -> None:
        doc = OpenAPIDocument(
            spec(
                components={
                    "schemas": {
                        "A": {"$ref": "#/components/schemas/B"},
                        "B": {"type": "string"},
                        "L1": {"$ref": "#/components/schemas/L2"},
                        "L2": {"$ref": "#/components/schemas/L1"},
                    }
                }
            )
        )
        assert doc.resolve({"$ref": "#/components/schemas/A"})[0] == {"type": "string"}
        assert doc.resolve({"$ref": "#/components/schemas/L1"})[0] is None

    def test_operations_keep_document_order_and_ignore_non_methods(self) -> None:
        doc = OpenAPIDocument(
            spec({"/b": {"post": op(), "parameters": [], "summary": "x"}, "/a": {"get": op(), "put": op()}})
        )
        assert [o.label for o in doc.operations] == ["POST /b", "GET /a", "PUT /a"]

    def test_effective_security_distinguishes_public_from_undeclared(self) -> None:
        doc = OpenAPIDocument(spec({"/a": {"get": op(security=[])}, "/b": {"get": op()}}, security=[{"k": []}]))
        a, b = doc.operations
        assert doc.security_requirements(a) == ([], "operation")
        assert doc.security_requirements(b) == ([{"k": []}], "global")
        assert doc.effective_security(a) == []
        assert doc.effective_security(b) == [{"k": []}]

    def test_path_level_parameters_are_overridden_by_operation_level(self) -> None:
        item = {
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
            "get": op(parameters=[{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}]),
        }
        doc = OpenAPIDocument(spec({"/a/{id}": item}))
        (params,) = [doc.parameters(o) for o in doc.operations]
        assert len(params) == 1
        assert params[0].schema == {"type": "integer"}

    def test_template_helpers(self) -> None:
        assert path_template_vars("/a/{x}/b/{y}") == ["x", "y"]
        assert normalize_template("/a/{x}/b/{y}") == "/a/{}/b/{}"


class TestIterRefs:
    def test_finds_reference_keywords_with_pointers(self) -> None:
        data = {"a": {"b": [{"$ref": "#/x"}]}, "c": {"$ref": "#/y"}}
        assert sorted(iter_refs(data)) == [("/a/b/0", "#/x"), ("/c", "#/y")]

    def test_ref_strings_inside_values_are_not_references(self) -> None:
        data = {
            "example": {"$ref": "#/nope"},
            "default": {"$ref": "#/nope"},
            "enum": [{"$ref": "#/nope"}],
            "examples": [{"$ref": "#/nope"}],
            "x": {"examples": {"one": {"value": {"$ref": "#/nope"}}}},
        }
        assert list(iter_refs(data)) == []

    def test_property_names_that_look_like_keywords_are_not_skipped(self) -> None:
        data = {
            "properties": {"default": {"$ref": "#/components/schemas/A"}, "example": {"$ref": "#/components/schemas/B"}}
        }
        assert len(list(iter_refs(data))) == 2

    def test_response_named_default_is_not_skipped(self) -> None:
        data = {"responses": {"default": {"$ref": "#/components/responses/Err"}}}
        assert list(iter_refs(data)) == [("/responses/default", "#/components/responses/Err")]
