"""Structural and quality rules: each rule has positive and negative cases."""

from __future__ import annotations

from typing import Any

import pytest

from fastapi_quality_gate import FindingKind, Severity
from helpers import only, op, run, slugs, spec

PARAM = {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}


class TestInvalidStructure:
    def test_valid_document_is_clean(self) -> None:
        assert only(run(spec({"/a": {"get": op()}})), "invalid-structure") == []

    @pytest.mark.parametrize(
        ("mutate", "fragment"),
        [
            (lambda d: d.pop("info"), "Missing required object 'info'"),
            (lambda d: d["info"].pop("title"), "'info.title'"),
            (lambda d: d["info"].pop("version"), "'info.version'"),
            (lambda d: d.update(paths=[]), "'paths' must be an object"),
            (lambda d: d.pop("paths"), "must contain 'paths'"),
            (lambda d: d["paths"].update({"no-slash": {}}), "must start with '/'"),
            (lambda d: d["paths"].update({"/x": "oops"}), "must be an object"),
            (lambda d: d["paths"]["/a"]["get"].pop("responses"), "'responses' must be a non-empty object"),
            (lambda d: d["paths"]["/a"]["get"].update(responses={"200": {}}), "no 'description'"),
            (lambda d: d["paths"]["/a"]["get"].update(parameters=[{"in": "query"}]), "needs a string 'name'"),
            (
                lambda d: d["paths"]["/a"]["get"].update(parameters=[{"name": "x", "in": "body"}]),
                "needs a string 'name'",
            ),
            (lambda d: d["paths"]["/a"]["get"].update(requestBody={"description": "x"}), "needs a 'content' object"),
        ],
    )
    def test_each_structural_problem_is_reported(self, mutate: Any, fragment: str) -> None:
        document = spec({"/a": {"get": op()}}, version="3.0.3")
        mutate(document)
        findings = only(run(document), "invalid-structure")
        assert findings, "expected a finding"
        assert any(fragment in f.message for f in findings), [f.message for f in findings]
        assert all(f.kind is FindingKind.DEFECT and f.severity is Severity.HIGH for f in findings)

    def test_openapi_31_does_not_require_responses_or_paths(self) -> None:
        document = spec({"/a": {"get": {}}}, version="3.1.0")
        assert only(run(document), "invalid-structure") == []
        webhooks_only = {"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "webhooks": {}}
        assert only(run(webhooks_only), "invalid-structure") == []

    def test_missing_openapi_field(self) -> None:
        findings = only(run({"info": {"title": "t", "version": "1"}, "paths": {}}), "invalid-structure")
        assert [f.message for f in findings] == ["Missing required field 'openapi'."]

    def test_locations_point_into_the_document(self) -> None:
        document = spec({"/a": {"get": op()}}, version="3.0.3")
        document["paths"]["/a"]["get"]["parameters"] = [{"in": "query"}]
        (finding,) = only(run(document), "invalid-structure")
        assert finding.location.pointer == "/paths/~1a/get/parameters/0"
        assert finding.location.operation_label() == "GET /a"


class TestUnsupportedVersionAndSkipping:
    @pytest.mark.parametrize("version", ["2.0", "3.2.0", "4.0.0", "foo"])
    def test_other_versions_run_only_structural_rules(self, version: str) -> None:
        document = {
            "swagger" if version == "2.0" else "openapi": version,
            "info": {"title": "t", "version": "1"},
            "paths": {"/a": {"get": {"operationId": "x_a_get"}}},
        }
        report = run(document)
        assert slugs(report) == ["unsupported-openapi-version"]
        assert report.findings[0].kind is FindingKind.UNVERIFIABLE
        skipped = {s.slug for s in report.rules_skipped if s.reason == "unsupported OpenAPI version"}
        assert {"duplicate-operation-id", "sensitive-schema-fields"} <= skipped

    @pytest.mark.parametrize("version", ["3.0.0", "3.0.3", "3.1.0", "3.1.1"])
    def test_supported_versions(self, version: str) -> None:
        assert "unsupported-openapi-version" not in slugs(run(spec(version=version)))


class TestRefs:
    def test_dangling_local_ref(self) -> None:
        document = spec(
            {
                "/a": {
                    "get": op(
                        responses={
                            "200": {
                                "description": "ok",
                                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Missing"}}},
                            }
                        }
                    )
                }
            }
        )
        (finding,) = only(run(document), "unresolved-ref")
        assert finding.severity is Severity.HIGH
        assert finding.evidence["ref"] == "#/components/schemas/Missing"
        assert finding.location.pointer is not None and finding.location.pointer.endswith("/schema/$ref")

    def test_resolving_refs_are_fine(self) -> None:
        document = spec(
            {
                "/a": {
                    "get": op(
                        responses={
                            "200": {
                                "description": "ok",
                                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/A"}}},
                            }
                        }
                    )
                }
            },
            {"schemas": {"A": {"type": "string"}}},
        )
        assert only(run(document), "unresolved-ref") == []

    @pytest.mark.parametrize(
        "ref", ["other.json#/A", "http://evil.example/x.json#/A", "../../../etc/passwd", "file:///etc/passwd"]
    )
    def test_external_refs_are_reported_but_never_followed(self, ref: str) -> None:
        document = spec(
            {
                "/a": {
                    "get": op(
                        responses={
                            "200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": ref}}}}
                        }
                    )
                }
            }
        )
        report = run(document)
        (finding,) = only(report, "external-ref-not-followed")
        assert finding.kind is FindingKind.UNVERIFIABLE and finding.severity is Severity.INFO
        assert only(report, "unresolved-ref") == []

    def test_ref_strings_in_examples_are_not_references(self) -> None:
        document = spec(
            {
                "/a": {
                    "get": op(
                        responses={
                            "200": {
                                "description": "ok",
                                "content": {"application/json": {"example": {"$ref": "#/nope"}}},
                            }
                        }
                    )
                }
            }
        )
        assert only(run(document), "unresolved-ref") == []


class TestDuplicateOperationId:
    def test_duplicates_are_reported_on_every_occurrence(self) -> None:
        document = spec(
            {
                "/a": {"get": op(operationId="x")},
                "/b": {"post": op(operationId="x")},
                "/c": {"get": op(operationId="y")},
            }
        )
        findings = only(run(document), "duplicate-operation-id")
        assert len(findings) == 2
        assert {f.location.operation_label() for f in findings} == {"GET /a", "POST /b"}
        assert all(f.kind is FindingKind.DEFECT and f.severity is Severity.HIGH for f in findings)
        assert findings[0].evidence["operations"] == ["GET /a", "POST /b"]

    def test_unique_ids_pass(self) -> None:
        document = spec({"/a": {"get": op(operationId="x")}, "/b": {"get": op(operationId="y")}})
        assert only(run(document), "duplicate-operation-id") == []

    def test_regression_missing_operation_ids_are_not_duplicates(self) -> None:
        document = spec({"/a": {"get": op()}, "/b": {"get": op()}})
        assert only(run(document), "duplicate-operation-id") == []


class TestAmbiguousPathTemplates:
    def test_same_hierarchy_different_names(self) -> None:
        document = spec({"/items/{id}": {"get": op()}, "/items/{item_id}": {"get": op()}})
        findings = only(run(document), "ambiguous-path-templates")
        assert len(findings) == 2
        assert all(f.severity is Severity.HIGH for f in findings)  # shared GET: second route unreachable

    def test_disjoint_methods_are_medium(self) -> None:
        document = spec({"/items/{id}": {"get": op()}, "/items/{item_id}": {"delete": op()}})
        assert {f.severity for f in only(run(document), "ambiguous-path-templates")} == {Severity.MEDIUM}

    def test_distinct_literals_are_fine(self) -> None:
        document = spec({"/items/{id}": {"get": op()}, "/items/me": {"get": op()}, "/other/{id}": {"get": op()}})
        assert only(run(document), "ambiguous-path-templates") == []


class TestPathParameterMismatch:
    def doc(
        self, path: str, params: list[dict[str, Any]], *, item_params: list[dict[str, Any]] | None = None
    ) -> dict[str, Any]:
        item: dict[str, Any] = {"get": op(parameters=params)}
        if item_params is not None:
            item["parameters"] = item_params
        return spec({path: item})

    def test_matching_declaration_is_clean(self) -> None:
        assert only(run(self.doc("/a/{id}", [PARAM])), "path-parameter-mismatch") == []

    def test_template_variable_without_parameter(self) -> None:
        (finding,) = only(run(self.doc("/a/{id}", [])), "path-parameter-mismatch")
        assert finding.severity is Severity.HIGH and finding.evidence["parameter"] == "id"

    def test_declared_but_unused_parameter(self) -> None:
        (finding,) = only(run(self.doc("/a", [PARAM])), "path-parameter-mismatch")
        assert finding.severity is Severity.MEDIUM and "not used in the path" in finding.message

    def test_path_parameter_must_be_required(self) -> None:
        (finding,) = only(run(self.doc("/a/{id}", [{**PARAM, "required": False}])), "path-parameter-mismatch")
        assert "required: true" in finding.message

    def test_duplicate_parameters(self) -> None:
        findings = only(run(self.doc("/a/{id}", [PARAM, PARAM])), "path-parameter-mismatch")
        assert any("declared twice" in f.message for f in findings)

    def test_path_level_parameters_count(self) -> None:
        assert only(run(self.doc("/a/{id}", [], item_params=[PARAM])), "path-parameter-mismatch") == []

    def test_parameter_refs_are_resolved(self) -> None:
        document = spec(
            {"/a/{id}": {"get": op(parameters=[{"$ref": "#/components/parameters/Id"}])}}, {"parameters": {"Id": PARAM}}
        )
        assert only(run(document), "path-parameter-mismatch") == []


class TestUnstableOperationId:
    @pytest.mark.parametrize(
        ("path", "method", "operation_id", "flagged"),
        [
            ("/users/{user_id}", "get", "read_user_users__user_id__get", True),
            ("/", "get", "root__get", True),
            ("/items", "post", "create_items_post", True),
            ("/items", "post", "createItem", False),
            ("/items", "post", "items_post", False),  # nothing before the suffix: not function-derived
            ("/items", "get", "create_items_post", False),
        ],
    )
    def test_detects_fastapi_default_pattern(self, path: str, method: str, operation_id: str, flagged: bool) -> None:
        report = run(spec({path: {method: op(operationId=operation_id)}}))
        assert bool(only(report, "unstable-operation-id")) is flagged

    def test_it_is_a_recommendation_not_an_error(self) -> None:
        (finding,) = only(run(spec({"/a": {"get": op(operationId="f_a_get")}})), "unstable-operation-id")
        assert finding.kind is FindingKind.RECOMMENDATION and finding.severity is Severity.LOW

    def test_matches_what_fastapi_really_generates(self) -> None:
        pytest.importorskip("fastapi")
        from fastapi import FastAPI

        app = FastAPI()

        @app.get("/users/{user_id}/orders")
        def list_orders(user_id: int) -> None: ...

        report = run(app.openapi())
        assert len(only(report, "unstable-operation-id")) == 1


class TestAmbiguousRequestBody:
    @pytest.mark.parametrize(
        ("method", "severity"), [("get", Severity.MEDIUM), ("head", Severity.MEDIUM), ("delete", Severity.LOW)]
    )
    def test_bodies_on_undefined_methods(self, method: str, severity: Severity) -> None:
        document = spec({"/a": {method: op(requestBody={"content": {"application/json": {}}})}})
        (finding,) = only(run(document), "ambiguous-request-body")
        assert finding.severity is severity and finding.kind is FindingKind.WARNING

    def test_post_with_body_is_fine(self) -> None:
        document = spec({"/a": {"post": op(requestBody={"content": {"application/json": {}}})}})
        assert only(run(document), "ambiguous-request-body") == []


class TestHttpMethodPolicy:
    def test_trace_is_flagged_by_default(self) -> None:
        (finding,) = only(run(spec({"/a": {"trace": op()}})), "http-method-policy")
        assert finding.kind is FindingKind.RECOMMENDATION

    def test_other_methods_are_fine_by_default(self) -> None:
        document = spec({"/a": {m: op() for m in ("get", "put", "post", "delete", "options", "head", "patch")}})
        assert only(run(document), "http-method-policy") == []

    def test_configured_allow_list_creates_policy_violations(self) -> None:
        document = spec({"/a": {"get": op(), "delete": op(), "patch": op()}})
        findings = only(run(document, {"policies": {"allowed-methods": ["get"]}}), "http-method-policy")
        assert {f.location.method for f in findings} == {"delete", "patch"}
        assert all(f.kind is FindingKind.POLICY_VIOLATION and f.severity is Severity.MEDIUM for f in findings)


class TestMissingResponseSchema:
    def response(self, schema: Any, status: str = "200", media: str = "application/json") -> dict[str, Any]:
        content = {media: {} if schema is None else {"schema": schema}}
        return spec({"/a": {"get": op(responses={status: {"description": "ok", "content": content}})}})

    @pytest.mark.parametrize("schema", [{}, None, {"title": "Response"}, {"description": "x", "x-note": 1}])
    def test_empty_schemas_are_reported(self, schema: Any) -> None:
        (finding,) = only(run(self.response(schema)), "missing-response-schema")
        assert finding.kind is FindingKind.RECOMMENDATION and finding.severity is Severity.INFO

    @pytest.mark.parametrize("schema", [{"type": "string"}, {"$ref": "#/components/schemas/A"}, {"anyOf": []}])
    def test_meaningful_schemas_are_not(self, schema: Any) -> None:
        assert only(run(self.response(schema)), "missing-response-schema") == []

    def test_non_json_and_non_success_and_204_are_ignored(self) -> None:
        assert only(run(self.response({}, media="text/html")), "missing-response-schema") == []
        assert only(run(self.response({}, status="404")), "missing-response-schema") == []
        assert only(run(self.response({}, status="204")), "missing-response-schema") == []

    def test_ignore_paths_option(self) -> None:
        table = {"rules": {"missing-response-schema": {"ignore-paths": ["/a"]}}}
        assert only(run(self.response({}), table), "missing-response-schema") == []

    def test_regression_missing_response_model_is_not_automatically_an_error(self) -> None:
        # A route without response_model must never exceed INFO unless the user raises it.
        report = run(self.response({}))
        assert report.max_severity() is Severity.INFO


class TestInconsistentSchema:
    def doc(self, schema: dict[str, Any]) -> dict[str, Any]:
        return spec({}, {"schemas": {"S": schema}})

    @pytest.mark.parametrize(
        ("schema", "check"),
        [
            ({"type": "integer", "minimum": 10, "maximum": 1}, "range"),
            ({"type": "string", "minLength": 5, "maxLength": 2}, "range"),
            ({"type": "array", "items": {}, "minItems": 3, "maxItems": 1}, "range"),
            ({"type": "integer", "enum": [1, "two"]}, "enum-type"),
            ({"type": "string", "enum": [1, 2]}, "enum-type"),
            ({"type": "object", "properties": {"a": {}}, "required": ["b"]}, "required-undeclared"),
        ],
    )
    def test_contradictions_are_found(self, schema: dict[str, Any], check: str) -> None:
        findings = only(run(self.doc(schema)), "inconsistent-schema")
        assert [f.evidence["check"] for f in findings] == [check]

    @pytest.mark.parametrize(
        "schema",
        [
            {"type": "integer", "minimum": 1, "maximum": 10},
            {"type": "integer", "minimum": 5, "maximum": 5},
            {"type": "string", "enum": ["a", None], "nullable": True},
            {"type": ["string", "null"], "enum": ["a", None]},
            {"type": "number", "enum": [1, 2.5]},
            {"allOf": [{"properties": {"a": {}}}], "required": ["a"], "properties": {"b": {}}},
            {"$ref": "#/components/schemas/X", "minimum": 5, "maximum": 1},
        ],
    )
    def test_consistent_schemas_pass(self, schema: dict[str, Any]) -> None:
        assert only(run(self.doc(schema)), "inconsistent-schema") == []

    def test_closed_object_requiring_unknown_property_is_a_defect(self) -> None:
        schema = {"type": "object", "properties": {"a": {}}, "required": ["b"], "additionalProperties": False}
        (finding,) = only(run(self.doc(schema)), "inconsistent-schema")
        assert finding.kind is FindingKind.DEFECT and finding.severity is Severity.MEDIUM

    def test_nested_schemas_are_visited(self) -> None:
        schema = {
            "type": "object",
            "properties": {"x": {"type": "array", "items": {"type": "integer", "minimum": 3, "maximum": 1}}},
        }
        (finding,) = only(run(self.doc(schema)), "inconsistent-schema")
        assert finding.location.pointer == "/components/schemas/S/properties/x/items"

    def test_booleans_are_not_numbers(self) -> None:
        assert only(run(self.doc({"type": "integer", "minimum": True, "maximum": False})), "inconsistent-schema") == []


class TestDescriptions:
    def test_missing_description_is_info(self) -> None:
        (finding,) = only(run(spec({"/a": {"get": op()}})), "missing-description")
        assert finding.severity is Severity.INFO

    def test_present_or_ignored_descriptions(self) -> None:
        assert only(run(spec({"/a": {"get": op(description="Does a thing")}})), "missing-description") == []
        assert only(run(spec({"/a": {"get": op(description="   ")}})), "missing-description")
        table = {"rules": {"missing-description": {"ignore-paths": ["/internal/*"]}}}
        assert only(run(spec({"/internal/x": {"get": op()}}), table), "missing-description") == []

    def test_missing_summary_is_off_by_default_and_togglable(self) -> None:
        document = spec({"/a": {"get": op()}})
        assert only(run(document), "missing-summary") == []
        assert len(only(run(document, {"rules": {"missing-summary": True}}), "missing-summary")) == 1
        assert (
            only(run(spec({"/a": {"get": op(summary="x")}}), {"rules": {"missing-summary": True}}), "missing-summary")
            == []
        )
