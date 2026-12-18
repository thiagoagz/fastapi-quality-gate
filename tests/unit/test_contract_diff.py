"""Semantic comparison of two OpenAPI contracts."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from fastapi_quality_gate import ChangeClass, InputError, QualityGate, Severity
from fastapi_quality_gate.contract.catalog import CHANGE_TYPES
from helpers import compare, config, only, op, slugs, spec

B, P, N = ChangeClass.BREAKING, ChangeClass.POTENTIALLY_BREAKING, ChangeClass.NON_BREAKING


def classes(report: Any) -> dict[str, ChangeClass | None]:
    return {f.slug: f.change_class for f in report.findings}


def json_body(schema: dict[str, Any], required: bool = True) -> dict[str, Any]:
    return {"requestBody": {"required": required, "content": {"application/json": {"schema": schema}}}}


def json_resp(schema: dict[str, Any], status: str = "200") -> dict[str, Any]:
    return {"responses": {status: {"description": "d", "content": {"application/json": {"schema": schema}}}}}


def doc_with(operation: dict[str, Any], path: str = "/x", method: str = "post") -> dict[str, Any]:
    return spec({path: {method: operation}})


def req(schema: dict[str, Any]) -> dict[str, Any]:
    return doc_with(op(**json_body(schema)))


def resp(schema: dict[str, Any]) -> dict[str, Any]:
    return doc_with(op(**json_resp(schema)), method="get")


OBJ = {"type": "object", "properties": {"a": {"type": "string"}}}
ARRAY = {"type": "array", "items": {"type": "string"}}


class TestIdentity:
    def test_identical_documents_have_no_changes(self) -> None:
        document = req(OBJ)
        report = compare(document, document)
        assert not report.findings
        assert report.exit_code(Severity.INFO) == 0

    def test_reordering_keys_is_not_a_change(self) -> None:
        a = req({"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "integer"}}})
        b = req({"properties": {"b": {"type": "integer"}, "a": {"type": "string"}}, "type": "object"})
        assert not compare(a, b).findings

    def test_documentation_only_changes_are_not_reported(self) -> None:
        a = doc_with(op(summary="old", description="old"))
        b = doc_with(op(summary="new", description="new", tags=["t"]))
        assert not compare(a, b).findings

    def test_unsupported_version_is_an_input_error(self) -> None:
        with pytest.raises(InputError, match="base document"):
            compare({"swagger": "2.0", "paths": {}}, spec())

    def test_counts_operations_compared(self) -> None:
        report = compare(doc_with(op()), doc_with(op()))
        assert report.checks_performed >= 1


class TestEndpoints:
    def test_removed(self) -> None:
        report = compare(doc_with(op()), spec({}))
        (f,) = report.findings
        assert (f.slug, f.change_class, f.severity) == ("endpoint-removed", B, Severity.HIGH)
        assert f.location.method.upper() == "POST" and f.location.path == "/x"

    def test_added(self) -> None:
        (f,) = compare(spec({}), doc_with(op())).findings
        assert (f.slug, f.change_class, f.severity) == ("endpoint-added", N, Severity.INFO)

    def test_info_severity_is_not_promoted_to_medium(self) -> None:
        """Regression: Severity.INFO is falsy; ``a or b`` chains silently replaced it."""
        (f,) = compare(spec({}), doc_with(op())).findings
        assert f.severity is Severity.INFO and not f.severity

    def test_removed_after_deprecation_is_only_potentially_breaking(self) -> None:
        (f,) = compare(doc_with(op(deprecated=True)), spec({})).findings
        assert (f.slug, f.change_class) == ("endpoint-removed-after-deprecation", P)

    def test_deprecating_and_undeprecating(self) -> None:
        assert classes(compare(doc_with(op()), doc_with(op(deprecated=True)))) == {"endpoint-deprecated": N}
        assert classes(compare(doc_with(op(deprecated=True)), doc_with(op()))) == {"endpoint-deprecation-removed": N}

    def test_method_change_is_remove_plus_add(self) -> None:
        report = compare(doc_with(op(), method="put"), doc_with(op(), method="patch"))
        assert sorted(slugs(report)) == ["endpoint-added", "endpoint-removed"]

    def test_path_parameter_rename_is_not_a_removal(self) -> None:
        a = spec(
            {
                "/u/{id}": {
                    "get": op(parameters=[{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}])
                }
            }
        )
        b = spec(
            {
                "/u/{user_id}": {
                    "get": op(
                        parameters=[{"name": "user_id", "in": "path", "required": True, "schema": {"type": "string"}}]
                    )
                }
            }
        )
        report = compare(a, b)
        assert slugs(report) == ["path-parameter-renamed"]
        assert report.findings[0].severity is Severity.LOW and report.findings[0].change_class is N

    def test_operation_id_change(self) -> None:
        (f,) = compare(doc_with(op(operationId="a")), doc_with(op(operationId="b"))).findings
        assert (f.slug, f.change_class) == ("operation-id-changed", P)

    def test_operation_id_added_or_removed_is_reported(self) -> None:
        assert "operation-id-changed" in slugs(compare(doc_with(op()), doc_with(op(operationId="b"))))

    def test_non_operation_path_keys_are_ignored(self) -> None:
        a = spec({"/x": {"summary": "s", "parameters": [], "get": op()}})
        b = spec({"/x": {"summary": "different", "get": op()}})
        assert not compare(a, b).findings


class TestParameters:
    @staticmethod
    def param(name: str = "q", where: str = "query", required: bool = False, **extra: Any) -> dict[str, Any]:
        return {"name": name, "in": where, "required": required, "schema": {"type": "string"}, **extra}

    def with_params(self, *params: dict[str, Any]) -> dict[str, Any]:
        return doc_with(op(parameters=list(params)), method="get")

    @pytest.mark.parametrize(
        ("before", "after", "expected"),
        [
            ([], [{"required": True}], {"parameter-added-required": B}),
            ([], [{"required": False}], {"parameter-added-optional": N}),
            ([{}], [], {"parameter-removed": P}),
            ([{"required": False}], [{"required": True}], {"parameter-became-required": B}),
            ([{"required": True}], [{"required": False}], {"parameter-became-optional": N}),
            ([{"where": "query"}], [{"where": "header"}], {"parameter-location-changed": B}),
            (
                [{"style": "form", "schema": ARRAY}],
                [{"style": "pipeDelimited", "schema": ARRAY}],
                {"parameter-style-changed": P},
            ),
            (
                [{"explode": True, "schema": ARRAY}],
                [{"explode": False, "schema": ARRAY}],
                {"parameter-style-changed": P},
            ),
            # scalars are serialised identically whatever the style says
            ([{"style": "form"}], [{"style": "label"}], {}),
        ],
    )
    def test_table(
        self, before: list[dict[str, Any]], after: list[dict[str, Any]], expected: dict[str, ChangeClass]
    ) -> None:
        def build(items: list[dict[str, Any]]) -> dict[str, Any]:
            return self.with_params(*[self.param(**item) for item in items])

        assert classes(compare(build(before), build(after))) == expected

    def test_same_name_in_two_locations_are_distinct_parameters(self) -> None:
        a = self.with_params(self.param("id", "query"), self.param("id", "header"))
        assert not compare(a, copy.deepcopy(a)).findings

    def test_parameter_schema_changes_are_diffed_as_request(self) -> None:
        a = self.with_params(self.param())
        b = self.with_params({**self.param(), "schema": {"type": "integer"}})
        assert classes(compare(a, b)) == {"schema-type-changed": B}

    def test_path_level_parameters_are_inherited(self) -> None:
        a = spec({"/x": {"parameters": [self.param()], "get": op()}})
        b = spec({"/x": {"get": op()}})
        assert classes(compare(a, b)) == {"parameter-removed": P}

    def test_operation_parameter_overrides_path_parameter(self) -> None:
        a = spec({"/x": {"parameters": [self.param(required=False)], "get": op()}})
        b = spec(
            {"/x": {"parameters": [self.param(required=False)], "get": op(parameters=[self.param(required=True)])}}
        )
        assert classes(compare(a, b)) == {"parameter-became-required": B}

    def test_referenced_parameters_are_resolved(self) -> None:
        components = {"parameters": {"Q": self.param(required=True)}}
        a = spec({"/x": {"get": op(parameters=[{"$ref": "#/components/parameters/Q"}])}}, components)
        b = spec({"/x": {"get": op(parameters=[self.param(required=True)])}})
        assert not compare(a, b).findings


class TestRequestBody:
    def test_added_required_and_optional(self) -> None:
        none = doc_with(op())
        assert classes(compare(none, req(OBJ))) == {"request-body-added-required": B}
        assert classes(compare(none, doc_with(op(**json_body(OBJ, required=False))))) == {
            "request-body-added-optional": N
        }

    def test_removed(self) -> None:
        assert classes(compare(req(OBJ), doc_with(op()))) == {"request-body-removed": P}

    def test_requiredness(self) -> None:
        optional = doc_with(op(**json_body(OBJ, required=False)))
        assert classes(compare(optional, req(OBJ))) == {"request-body-became-required": B}
        assert classes(compare(req(OBJ), optional)) == {"request-body-became-optional": N}

    def test_media_types(self) -> None:
        a = doc_with(
            op(requestBody={"content": {"application/json": {"schema": OBJ}, "application/xml": {"schema": OBJ}}})
        )
        b = doc_with(op(requestBody={"content": {"application/json": {"schema": OBJ}}}))
        assert classes(compare(a, b)) == {"request-media-type-removed": B}
        assert classes(compare(b, a)) == {"request-media-type-added": N}

    def test_media_type_parameters_and_case_are_ignored(self) -> None:
        a = doc_with(op(requestBody={"content": {"application/json": {"schema": OBJ}}}))
        b = doc_with(op(requestBody={"content": {"Application/JSON; charset=utf-8": {"schema": OBJ}}}))
        assert not compare(a, b).findings


class TestResponses:
    def test_success_removed(self) -> None:
        a = doc_with(op(responses={"200": {"description": "d"}, "201": {"description": "d"}}))
        b = doc_with(op(responses={"200": {"description": "d"}}))
        assert classes(compare(a, b)) == {"response-success-removed": B}

    def test_error_removed_is_potentially_breaking(self) -> None:
        a = doc_with(op(responses={"200": {"description": "d"}, "404": {"description": "d"}}))
        b = doc_with(op(responses={"200": {"description": "d"}}))
        assert classes(compare(a, b)) == {"response-error-removed": P}

    def test_response_added(self) -> None:
        a = doc_with(op(responses={"200": {"description": "d"}}))
        b = doc_with(op(responses={"200": {"description": "d"}, "404": {"description": "d"}}))
        assert classes(compare(a, b)) == {"response-added": N}

    def test_default_and_range_responses_are_matched_by_key(self) -> None:
        a = doc_with(op(responses={"2XX": {"description": "d"}, "default": {"description": "d"}}))
        assert not compare(a, copy.deepcopy(a)).findings
        b = doc_with(op(responses={"2XX": {"description": "d"}}))
        assert classes(compare(a, b)) == {"response-error-removed": P}

    def test_response_media_types(self) -> None:
        a = doc_with(op(responses={"200": {"description": "d", "content": {"application/json": {}, "text/csv": {}}}}))
        b = doc_with(op(responses={"200": {"description": "d", "content": {"application/json": {}}}}))
        assert classes(compare(a, b)) == {"response-media-type-removed": B}
        assert classes(compare(b, a)) == {"response-media-type-added": N}

    def test_header_removed(self) -> None:
        a = doc_with(
            op(responses={"200": {"description": "d", "headers": {"X-Rate": {"schema": {"type": "integer"}}}}})
        )
        b = doc_with(op(responses={"200": {"description": "d"}}))
        assert classes(compare(a, b)) == {"response-header-removed": P}

    def test_fastapi_automatic_422_is_ignored(self) -> None:
        validation = {
            "description": "Validation Error",
            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/HTTPValidationError"}}},
        }
        schemas = {
            "HTTPValidationError": {
                "type": "object",
                "properties": {"detail": {"type": "array", "items": {"type": "string"}}},
            }
        }
        a = spec({"/x": {"get": op(responses={"200": {"description": "d"}, "422": validation})}}, {"schemas": schemas})
        b = spec({"/x": {"get": op()}})
        assert not compare(a, b).findings
        assert not compare(b, a).findings

    def test_a_custom_422_is_not_ignored(self) -> None:
        a = doc_with(op(responses={"200": {"description": "d"}, "422": {"description": "custom"}}))
        b = doc_with(op())
        assert classes(compare(a, b)) == {"response-error-removed": P}


class TestSchemaDirectionality:
    """The same edit is breaking on one side of the wire and harmless on the other."""

    def prop(self, **props: Any) -> dict[str, Any]:
        return {"type": "object", "properties": props}

    @pytest.mark.parametrize(
        ("before", "after", "request_class", "response_class"),
        [
            # type
            ({"type": "integer"}, {"type": "string"}, B, B),
            ({"type": "integer"}, {"type": "number"}, N, B),  # request widens; response may now be fractional
            ({"type": "number"}, {"type": "integer"}, B, N),
            # constraints
            ({"type": "string", "maxLength": 10}, {"type": "string", "maxLength": 5}, B, N),
            ({"type": "string", "maxLength": 5}, {"type": "string", "maxLength": 10}, N, P),
            ({"type": "string"}, {"type": "string", "minLength": 3}, B, N),
            ({"type": "integer", "minimum": 0}, {"type": "integer", "minimum": 5}, B, N),
            ({"type": "integer", "maximum": 10}, {"type": "integer", "maximum": 5}, B, N),
            # enums
            ({"enum": ["a", "b"]}, {"enum": ["a"]}, B, N),
            ({"enum": ["a"]}, {"enum": ["a", "b"]}, N, P),
        ],
    )
    def test_table(
        self, before: dict[str, Any], after: dict[str, Any], request_class: ChangeClass, response_class: ChangeClass
    ) -> None:
        assert {f.change_class for f in compare(req(before), req(after)).findings} == {request_class}
        assert {f.change_class for f in compare(resp(before), resp(after)).findings} == {response_class}

    def test_property_added(self) -> None:
        a, b = self.prop(a={"type": "string"}), {**self.prop(a={"type": "string"}, b={"type": "string"})}
        assert classes(compare(req(a), req(b))) == {"schema-property-added": N}
        assert classes(compare(resp(a), resp(b))) == {"schema-property-added": N}

    def test_required_property_added_on_request_breaks(self) -> None:
        a = self.prop(a={"type": "string"})
        b = {**self.prop(a={"type": "string"}, b={"type": "string"}), "required": ["b"]}
        assert classes(compare(req(a), req(b))) == {"schema-property-added": B}
        assert classes(compare(resp(a), resp(b))) == {"schema-property-added": N}

    def test_property_removed(self) -> None:
        a, b = self.prop(a={"type": "string"}, b={"type": "string"}), self.prop(a={"type": "string"})
        # optional property: clients must already cope with its absence
        assert classes(compare(resp(a), resp(b))) == {"schema-property-removed": P}
        assert classes(compare(req(a), req(b))) == {"schema-property-removed": P}

    def test_required_response_property_removed_breaks(self) -> None:
        a = {**self.prop(a={"type": "string"}, b={"type": "string"}), "required": ["a", "b"]}
        b = {**self.prop(a={"type": "string"}), "required": ["a"]}
        assert B in {f.change_class for f in compare(resp(a), resp(b)).findings}

    def test_requiredness(self) -> None:
        optional = self.prop(a={"type": "string"})
        required = {**optional, "required": ["a"]}
        assert classes(compare(req(optional), req(required))) == {"schema-requiredness-changed": B}
        assert classes(compare(req(required), req(optional))) == {"schema-requiredness-changed": N}
        assert classes(compare(resp(required), resp(optional))) == {"schema-requiredness-changed": B}
        assert classes(compare(resp(optional), resp(required))) == {"schema-requiredness-changed": N}

    def test_additional_properties_closed(self) -> None:
        a, b = self.prop(a={"type": "string"}), {**self.prop(a={"type": "string"}), "additionalProperties": False}
        # clients sending extra keys cannot be ruled out statically
        assert classes(compare(req(a), req(b))) == {"schema-additional-properties-changed": P}
        assert classes(compare(resp(a), resp(b))) == {"schema-additional-properties-changed": N}

    def test_alternatives(self) -> None:
        one = {"oneOf": [{"type": "string"}]}
        two = {"oneOf": [{"type": "string"}, {"type": "integer"}]}
        assert not compare(req(one), req(two)).findings  # request accepts more: safe
        assert {f.change_class for f in compare(req(two), req(one)).findings} == {B}
        assert {f.change_class for f in compare(resp(one), resp(two)).findings} == {B}
        assert not compare(resp(two), resp(one)).findings  # response narrows: safe

    def test_array_items_are_compared(self) -> None:
        a = {"type": "array", "items": {"type": "integer"}}
        b = {"type": "array", "items": {"type": "string"}}
        (f,) = compare(resp(a), resp(b)).findings
        assert f.slug == "schema-type-changed" and f.change_class is B
        assert "items" in (f.location.pointer or "") or "items" in f.message

    def test_default_change_is_potentially_breaking_low(self) -> None:
        a, b = {"type": "integer", "default": 1}, {"type": "integer", "default": 2}
        (f,) = compare(req(a), req(b)).findings
        assert (f.slug, f.change_class, f.severity) == ("schema-default-changed", P, Severity.LOW)

    def test_format_change_is_flagged(self) -> None:
        a, b = {"type": "string", "format": "date"}, {"type": "string", "format": "date-time"}
        assert "schema-format-changed" in slugs(compare(req(a), req(b)))

    def test_undeterminable_impact_is_potentially_breaking(self) -> None:
        a, b = {"type": "string", "pattern": "^a"}, {"type": "string", "pattern": "^b"}
        assert {f.change_class for f in compare(req(a), req(b)).findings} == {P}
        c = {"type": "integer", "multipleOf": 2}
        d = {"type": "integer", "multipleOf": 3}
        assert {f.change_class for f in compare(req(c), req(d)).findings} == {P}

    def test_removing_a_request_pattern_only_loosens(self) -> None:
        a, b = {"type": "string", "pattern": "^a"}, {"type": "string"}
        assert {f.change_class for f in compare(req(a), req(b)).findings} == {N}


class TestNormalisation:
    def test_nullable_encodings_are_equivalent(self) -> None:
        any_of = {"anyOf": [{"type": "string"}, {"type": "null"}]}
        type_list = {"type": ["string", "null"]}
        assert not compare(req(any_of), req(type_list)).findings

    def test_openapi_30_nullable_matches_31_encoding(self) -> None:
        old = spec({"/x": {"post": op(**json_body({"type": "string", "nullable": True}))}}, version="3.0.3")
        new = req({"anyOf": [{"type": "string"}, {"type": "null"}]})
        assert not compare(old, new).findings

    def test_becoming_nullable(self) -> None:
        plain, nullable = {"type": "string"}, {"anyOf": [{"type": "string"}, {"type": "null"}]}
        assert classes(compare(resp(plain), resp(nullable))) == {"schema-nullability-changed": B}
        assert classes(compare(req(plain), req(nullable))) == {"schema-nullability-changed": N}
        assert classes(compare(req(nullable), req(plain))) == {"schema-nullability-changed": B}

    def test_allof_is_flattened(self) -> None:
        a = {"allOf": [{"type": "object", "properties": {"a": {"type": "string"}}}, {"required": ["a"]}]}
        b = {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]}
        assert not compare(req(a), req(b)).findings

    def test_moving_a_schema_into_components_is_not_a_change(self) -> None:
        inline = req(OBJ)
        referenced = spec(
            {"/x": {"post": op(**json_body({"$ref": "#/components/schemas/Body"}))}}, {"schemas": {"Body": OBJ}}
        )
        assert not compare(inline, referenced).findings

    def test_renaming_a_component_is_not_a_change(self) -> None:
        def build(name: str) -> dict[str, Any]:
            return spec(
                {"/x": {"post": op(**json_body({"$ref": f"#/components/schemas/{name}"}))}}, {"schemas": {name: OBJ}}
            )

        assert not compare(build("Old"), build("New")).findings

    def test_change_inside_a_component_is_reported_at_every_use(self) -> None:
        def build(kind: str) -> dict[str, Any]:
            schema = {"type": "object", "properties": {"a": {"type": kind}}}
            ref = {"$ref": "#/components/schemas/S"}
            return spec(
                {"/a": {"post": op(**json_body(ref))}, "/b": {"post": op(**json_body(ref))}}, {"schemas": {"S": schema}}
            )

        report = compare(build("integer"), build("string"))
        assert sorted((f.location.path or "") for f in report.findings) == ["/a", "/b"]


class TestRecursion:
    @staticmethod
    def tree(value_type: str) -> dict[str, Any]:
        node = {
            "type": "object",
            "properties": {
                "value": {"type": value_type},
                "children": {"type": "array", "items": {"$ref": "#/components/schemas/Node"}},
            },
        }
        return spec(
            {"/t": {"get": op(**json_resp({"$ref": "#/components/schemas/Node"}))}}, {"schemas": {"Node": node}}
        )

    def test_identical_recursive_schemas_terminate_without_changes(self) -> None:
        assert not compare(self.tree("string"), self.tree("string")).findings

    def test_change_inside_a_recursive_schema_is_reported_once(self) -> None:
        report = compare(self.tree("string"), self.tree("integer"))
        assert slugs(report) == ["schema-type-changed"]

    def test_mutually_recursive_schemas(self) -> None:
        def build(kind: str) -> dict[str, Any]:
            schemas = {
                "A": {"type": "object", "properties": {"b": {"$ref": "#/components/schemas/B"}, "k": {"type": kind}}},
                "B": {"type": "object", "properties": {"a": {"$ref": "#/components/schemas/A"}}},
            }
            return spec({"/t": {"get": op(**json_resp({"$ref": "#/components/schemas/A"}))}}, {"schemas": schemas})

        assert not compare(build("string"), build("string")).findings
        assert slugs(compare(build("string"), build("integer"))) == ["schema-type-changed"]

    def test_unresolvable_refs_do_not_crash(self) -> None:
        broken = req({"$ref": "#/components/schemas/Missing"})
        report = compare(broken, req(OBJ))
        assert isinstance(report.findings, tuple)


class TestSecurity:
    SCHEMES = {
        "securitySchemes": {
            "jwt": {"type": "http", "scheme": "bearer"},
            "key": {"type": "apiKey", "in": "header", "name": "X-K"},
        }
    }

    def build(
        self, security: Any = None, global_security: Any = None, schemes: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        operation = op() if security is None else op(security=security)
        extra: dict[str, Any] = {} if global_security is None else {"security": global_security}
        return spec({"/x": {"get": operation}}, schemes if schemes is not None else self.SCHEMES, **extra)

    def test_added(self) -> None:
        (f,) = compare(self.build(), self.build(security=[{"jwt": []}])).findings
        assert (f.slug, f.change_class) == ("security-requirement-added", B)

    def test_removed_is_non_breaking_but_medium(self) -> None:
        (f,) = compare(self.build(security=[{"jwt": []}]), self.build()).findings
        assert (f.slug, f.change_class, f.severity) == ("security-requirement-removed", N, Severity.MEDIUM)

    def test_empty_requirement_alternative_means_optional_auth(self) -> None:
        optional = self.build(security=[{"jwt": []}, {}])
        assert not compare(self.build(), optional).findings

    def test_global_security_is_inherited(self) -> None:
        inherited = self.build(global_security=[{"jwt": []}])
        explicit = self.build(security=[{"jwt": []}])
        assert not compare(inherited, explicit).findings

    def test_operation_can_opt_out_of_global_security(self) -> None:
        a = self.build(global_security=[{"jwt": []}])
        b = self.build(security=[], global_security=[{"jwt": []}])
        assert classes(compare(a, b)) == {"security-requirement-removed": N}

    def test_alternative_removed_or_scope_added(self) -> None:
        both = self.build(security=[{"jwt": []}, {"key": []}])
        jwt_only = self.build(security=[{"jwt": []}])
        # one of two alternatives dropped: only clients using it break, and we cannot know if any do
        assert classes(compare(both, jwt_only)) == {"security-requirement-changed": P}
        assert not compare(jwt_only, both).findings
        scoped = self.build(security=[{"jwt": ["admin"]}])
        assert classes(compare(jwt_only, scoped)) == {"security-requirement-changed": B}
        assert not compare(scoped, jwt_only).findings

    def test_scheme_definition_change(self) -> None:
        a = self.build(security=[{"jwt": []}])
        changed = {
            "securitySchemes": {
                **self.SCHEMES["securitySchemes"],
                "jwt": {"type": "apiKey", "in": "header", "name": "X-J"},
            }
        }
        b = self.build(security=[{"jwt": []}], schemes=changed)
        assert classes(compare(a, b)) == {"security-scheme-changed": B}

    def test_unused_scheme_change_is_not_reported(self) -> None:
        a = self.build()
        changed = {
            "securitySchemes": {
                **self.SCHEMES["securitySchemes"],
                "jwt": {"type": "apiKey", "in": "header", "name": "X-J"},
            }
        }
        assert not compare(a, self.build(schemes=changed)).findings


class TestConfiguration:
    def test_every_change_type_has_a_catalog_entry_and_unique_id(self) -> None:
        ids = [m.id for m in CHANGE_TYPES.values()]
        assert len(ids) == len(set(ids)) and all(i.startswith("FQG3") for i in ids)

    def test_severity_override(self) -> None:
        table = {"rules": {"endpoint-removed": {"severity": "critical"}}}
        (f,) = compare(doc_with(op()), spec({}), table).findings
        assert f.severity is Severity.CRITICAL

    def test_override_to_info_is_respected(self) -> None:
        """Regression: explicit INFO must not fall through to the default."""
        table = {"rules": {"endpoint-removed": {"severity": "info"}}}
        (f,) = compare(doc_with(op()), spec({}), table).findings
        assert f.severity is Severity.INFO

    def test_disabled_change_type_is_skipped_and_listed(self) -> None:
        table = {"rules": {"endpoint-added": {"enabled": False}}}
        report = compare(spec({}), doc_with(op()), table)
        assert not report.findings
        assert "endpoint-added" in {s.slug for s in report.rules_skipped}

    def test_gate_threshold_on_change_class_severity(self) -> None:
        report = compare(doc_with(op()), spec({}))
        assert report.exit_code(Severity.HIGH) == 1
        assert compare(spec({}), doc_with(op())).exit_code(Severity.LOW) == 0

    def test_justified_exclusion_suppresses_a_change(self) -> None:
        table = {
            "exclude": [{"rule": "endpoint-removed", "path": "/x", "reason": "internal endpoint, removed on purpose"}]
        }
        report = compare(doc_with(op()), spec({}), table)
        assert report.violations(Severity.HIGH) == []

    def test_findings_are_sorted_deterministically(self) -> None:
        a = spec({"/a": {"get": op()}, "/b": {"get": op()}, "/c": {"get": op()}})
        first = [f.fingerprint for f in compare(a, spec({})).findings]
        second = [f.fingerprint for f in compare(copy.deepcopy(a), spec({})).findings]
        assert first == second and len(first) == 3

    def test_api_accepts_paths(self, tmp_path: Any) -> None:
        import json

        base, target = tmp_path / "a.json", tmp_path / "b.json"
        base.write_text(json.dumps(doc_with(op())), encoding="utf-8")
        target.write_text(json.dumps(spec({})), encoding="utf-8")
        report = QualityGate(config()).compare(base, target)
        assert slugs(report) == ["endpoint-removed"]
        assert report.base is not None and report.base.file == str(base)


@pytest.mark.parametrize("slug", sorted(CHANGE_TYPES))
def test_every_change_type_documents_itself(slug: str) -> None:
    meta = CHANGE_TYPES[slug]
    assert meta.explanation and meta.suggestion and meta.name
    assert only(compare(spec({}), spec({})), slug) == []


class TestAmbiguousTemplates:
    """Regression: two paths with the same normalised template were collapsed into one operation."""

    @staticmethod
    def two(first: str = "/u/{id}", second: str = "/u/{user_id}") -> dict[str, Any]:
        return spec({first: {"get": op(operationId="a")}, second: {"get": op(operationId="b")}})

    def test_every_removed_operation_is_reported(self) -> None:
        report = compare(self.two(), spec({}))
        assert sorted(f.location.path for f in report.findings if f.slug == "endpoint-removed") == [
            "/u/{id}",
            "/u/{user_id}",
        ]

    def test_every_added_operation_is_reported(self) -> None:
        report = compare(spec({}), self.two())
        assert len([f for f in report.findings if f.slug == "endpoint-added"]) == 2

    def test_only_the_unmatched_one_is_removed(self) -> None:
        base = self.two()
        target = spec({"/u/{id}": {"get": op(operationId="a")}})
        report = compare(base, target)
        assert [(f.slug, f.location.path) for f in report.findings] == [("endpoint-removed", "/u/{user_id}")]

    def test_exact_paths_are_paired_before_positional_matching(self) -> None:
        one, two = ("/u/{id}", op(operationId="a")), ("/u/{user_id}", op(operationId="b"))
        base = spec({one[0]: {"get": one[1]}, two[0]: {"get": two[1]}})
        target = spec({two[0]: {"get": two[1]}, one[0]: {"get": one[1]}})  # same operations, other order
        assert not compare(base, target).findings

    def test_operations_compared_counts_all_of_them(self) -> None:
        assert compare(self.two(), self.two()).checks_performed >= 2
