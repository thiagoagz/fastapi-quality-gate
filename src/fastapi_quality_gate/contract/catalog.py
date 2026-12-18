"""Catalogue of contract-change types (``FQG3xx``).

Each entry is a :class:`RuleMeta`, so changes are configurable, documentable and
exported to SARIF exactly like rules.  Entries whose compatibility depends on
the *direction* of data flow (request vs. response) have ``change_class=None``;
the comparator assigns the class per finding.
"""

from __future__ import annotations

from fastapi_quality_gate.models import Category, ChangeClass, FindingKind, RuleMeta, Scope, Severity

B, P, N = ChangeClass.BREAKING, ChangeClass.POTENTIALLY_BREAKING, ChangeClass.NON_BREAKING
_SEVERITY = {B: Severity.HIGH, P: Severity.MEDIUM, N: Severity.INFO}


def severity_for(change_class: ChangeClass) -> Severity:
    """Default severity of a compatibility class."""
    return _SEVERITY[change_class]


def _c(
    number: int,
    slug: str,
    name: str,
    change_class: ChangeClass | None,
    explanation: str,
    suggestion: str,
    severity: Severity | None = None,
) -> RuleMeta:
    default = severity if severity is not None else (_SEVERITY[change_class] if change_class else Severity.MEDIUM)
    return RuleMeta(
        id=f"FQG{number}",
        slug=slug,
        name=name,
        description=name,
        category=Category.CONTRACT,
        default_severity=default,
        default_kind=FindingKind.CHANGE,
        explanation=explanation,
        suggestion=suggestion,
        scope=Scope.CONTRACT,
        change_class=change_class,
    )


_RESTORE = "Restore the previous behaviour, or release it as a new API version and announce the change."
_DOC = "Review the change with the API's consumers; no action is needed if it is intended."

_ENTRIES: tuple[RuleMeta, ...] = (
    _c(
        301,
        "endpoint-removed",
        "Endpoint removed",
        B,
        "A path+method that existed in the base contract is gone. Every client calling it now fails.",
        _RESTORE,
    ),
    _c(
        302,
        "endpoint-removed-after-deprecation",
        "Deprecated endpoint removed",
        P,
        "The endpoint was marked deprecated before removal, so consumers were warned; whether they "
        "have migrated cannot be known from the contract.",
        "Confirm that no consumer still calls it (access logs) before releasing.",
    ),
    _c(
        303,
        "endpoint-added",
        "Endpoint added",
        N,
        "A new operation is available; existing clients are unaffected.",
        _DOC,
    ),
    _c(
        304,
        "endpoint-deprecated",
        "Endpoint deprecated",
        N,
        "The operation is now marked deprecated. It still works.",
        "Announce a removal date to consumers.",
    ),
    _c(
        305,
        "endpoint-deprecation-removed",
        "Deprecation removed",
        N,
        "The operation is no longer marked deprecated.",
        _DOC,
    ),
    _c(
        306,
        "operation-id-changed",
        "operationId changed",
        P,
        "Client generators use operationId as the method name, so SDK users must rename their calls. "
        "The HTTP interface itself is unchanged. With FastAPI this usually happens after renaming a "
        "handler function or editing a path (see rule unstable-operation-id).",
        "Pin operation_id explicitly, or version the SDK accordingly.",
    ),
    _c(
        307,
        "path-parameter-renamed",
        "Path parameter renamed",
        N,
        "The URL shape is identical, but SDKs generated from the contract name the argument differently.",
        "Mention it in the SDK changelog.",
        Severity.LOW,
    ),
    _c(
        310,
        "parameter-added-required",
        "Required parameter added",
        B,
        "Existing clients do not send the new required parameter, so their requests are rejected.",
        "Make the parameter optional with a default, or introduce a new API version.",
    ),
    _c(311, "parameter-added-optional", "Optional parameter added", N, "Existing clients are unaffected.", _DOC),
    _c(
        312,
        "parameter-removed",
        "Parameter removed",
        P,
        "The server stopped declaring the parameter. Clients that still send it are usually "
        "ignored silently, but they may expect the behaviour it controlled.",
        "Keep accepting the parameter (deprecated) for a release before removing it.",
    ),
    _c(
        313,
        "parameter-became-required",
        "Parameter became required",
        B,
        "Clients that omit the parameter now get a validation error.",
        "Keep it optional and apply a default, or version the API.",
    ),
    _c(
        314,
        "parameter-became-optional",
        "Parameter became optional",
        N,
        "Requests that always sent the parameter keep working.",
        _DOC,
    ),
    _c(
        315,
        "parameter-location-changed",
        "Parameter location changed",
        B,
        "The parameter moved between query, header, path or cookie. Clients still send it in the "
        "old place, where the server no longer reads it.",
        _RESTORE,
    ),
    _c(
        316,
        "parameter-style-changed",
        "Parameter serialisation changed",
        P,
        "style/explode determine how arrays and objects are encoded; clients encoding differently "
        "will be misread. Whether any client is affected cannot be determined statically.",
        "Confirm the encoding with consumers.",
    ),
    _c(
        320,
        "request-body-added-required",
        "Required request body added",
        B,
        "Clients that call the operation without a body are now rejected.",
        _RESTORE,
    ),
    _c(321, "request-body-added-optional", "Optional request body added", N, "Existing clients are unaffected.", _DOC),
    _c(
        322,
        "request-body-removed",
        "Request body removed",
        P,
        "The operation no longer declares a body. Clients that still send one are usually "
        "ignored, but may rely on its effect.",
        "Keep accepting the body for a deprecation period.",
    ),
    _c(
        323,
        "request-body-became-required",
        "Request body became required",
        B,
        "Clients that call the operation without a body are now rejected.",
        _RESTORE,
    ),
    _c(
        324,
        "request-body-became-optional",
        "Request body became optional",
        N,
        "Clients that always send a body keep working.",
        _DOC,
    ),
    _c(
        325,
        "request-media-type-removed",
        "Request media type removed",
        B,
        "Clients sending that Content-Type now get 415 Unsupported Media Type.",
        _RESTORE,
    ),
    _c(326, "request-media-type-added", "Request media type added", N, "Existing clients are unaffected.", _DOC),
    _c(
        330,
        "response-success-removed",
        "Success response removed",
        B,
        "Clients written against that 2xx status/shape no longer get it.",
        _RESTORE,
    ),
    _c(
        331,
        "response-error-removed",
        "Error response removed",
        P,
        "A documented non-success response disappeared from the contract. Clients may still "
        "receive it at runtime, or may have handled it specifically.",
        "Check whether the server can still return it.",
    ),
    _c(
        332,
        "response-added",
        "Response added",
        N,
        "A new status code is documented. Clients with a catch-all error handler are unaffected.",
        _DOC,
    ),
    _c(
        333,
        "response-media-type-removed",
        "Response media type removed",
        B,
        "Clients that request or parse that Content-Type no longer receive it.",
        _RESTORE,
    ),
    _c(334, "response-media-type-added", "Response media type added", N, "Existing clients are unaffected.", _DOC),
    _c(
        335,
        "response-header-removed",
        "Response header removed",
        P,
        "Clients may read the header (rate limits, pagination links, ETags).",
        "Keep emitting the header.",
    ),
    _c(
        340,
        "schema-type-changed",
        "Schema type changed",
        None,
        "Request side: narrowing the accepted types breaks clients that send the old ones. "
        "Response side: widening or changing the produced types breaks clients that parse them.",
        "Keep the type compatible, or version the API.",
    ),
    _c(
        341,
        "schema-nullability-changed",
        "Nullability changed",
        None,
        "Request: a value that used to be allowed (null) may be rejected. Response: a value that "
        "was never null may now be null and crash clients.",
        "Keep the nullability compatible.",
    ),
    _c(
        342,
        "schema-enum-changed",
        "Enum values changed",
        None,
        "Request: removing a value rejects clients that send it. Response: adding a value may "
        "break clients that switch over the known values.",
        "Treat enums as open on the response side, and never remove accepted values.",
    ),
    _c(
        343,
        "schema-format-changed",
        "Format changed",
        None,
        "Format changes alter validation (request) or parsing (response) without changing the type.",
        "Confirm the new format with consumers.",
    ),
    _c(
        344,
        "schema-constraint-changed",
        "Constraint changed",
        None,
        "Request: tighter constraints (maxLength lowered, minimum raised, pattern added) reject "
        "previously valid input. Response: looser constraints may produce values clients do not expect.",
        "Loosen request constraints and tighten response constraints only.",
    ),
    _c(
        345,
        "schema-property-added",
        "Property added",
        None,
        "Request: a new *required* property breaks clients that do not send it. Response: new "
        "properties are normally safe.",
        "Make new request properties optional.",
    ),
    _c(
        346,
        "schema-property-removed",
        "Property removed",
        None,
        "Response: clients may read the property. Request: clients may still send it; this only "
        "breaks if the schema forbids additional properties.",
        "Deprecate the property first and keep returning it for a release.",
    ),
    _c(
        347,
        "schema-requiredness-changed",
        "Required flag changed",
        None,
        "Request: optional -> required breaks clients that omit it. Response: required -> optional "
        "breaks clients that assume it is always present.",
        "Keep requiredness compatible.",
    ),
    _c(
        348,
        "schema-additional-properties-changed",
        "additionalProperties changed",
        None,
        "Closing an object (false) makes requests with extra keys fail; opening a response object "
        "lets unexpected keys appear.",
        "Confirm with consumers.",
    ),
    _c(
        349,
        "schema-alternatives-changed",
        "oneOf/anyOf alternatives changed",
        None,
        "Request: dropping an alternative rejects clients using it. Response: adding an "
        "alternative introduces shapes clients do not handle.",
        "Add alternatives on the request side and remove them on the response side only.",
    ),
    _c(
        350,
        "schema-default-changed",
        "Default value changed",
        P,
        "Clients that omit the value silently get different behaviour.",
        "Announce the new default.",
        Severity.LOW,
    ),
    _c(
        360,
        "security-requirement-added",
        "Authentication added",
        B,
        "An operation that was open now requires credentials; unauthenticated clients are rejected.",
        "Introduce the requirement behind a new API version, or give clients a migration window.",
    ),
    _c(
        361,
        "security-requirement-removed",
        "Authentication removed",
        N,
        "Clients keep working, but access control was loosened. Review this change as a security decision.",
        "Confirm the endpoint is meant to be public.",
        Severity.MEDIUM,
    ),
    _c(
        362,
        "security-requirement-changed",
        "Authentication requirement changed",
        None,
        "Alternatives were removed or scopes were added. Tokens that satisfied the old requirement "
        "may no longer be accepted.",
        "Keep accepting the old alternatives during a migration.",
    ),
    _c(
        363,
        "security-scheme-changed",
        "Security scheme changed",
        B,
        "The type, location, name or scheme of a security scheme in use changed; existing clients "
        "authenticate the old way.",
        _RESTORE,
    ),
)

CHANGE_TYPES: dict[str, RuleMeta] = {meta.slug: meta for meta in _ENTRIES}
"""Mapping ``slug -> RuleMeta`` of all contract-change types."""
