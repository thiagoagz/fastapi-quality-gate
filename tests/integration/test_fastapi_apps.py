"""Analysis of real FastAPI applications (``--app`` mode)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi import Depends, FastAPI, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import APIKeyHeader, OAuth2PasswordBearer
from pydantic import BaseModel

from fastapi_quality_gate import AppLoadError, FindingKind, QualityGate, Severity
from fastapi_quality_gate.integrations.fastapi import inspect_app, load_app
from helpers import config, only, slugs

APPS = Path(__file__).resolve().parents[1] / "fixtures" / "apps"
POLICY = {"policies": {"require-security": "mutating", "public-operations": ["POST /token"]}}

pytestmark = pytest.mark.fastapi


def analyse(import_string: str, table: dict[str, Any] | None = None) -> Any:
    app = load_app(import_string, app_dir=str(APPS))
    return QualityGate(config(table)).analyze_app(app, name=import_string)


class TestCleanApp:
    def test_no_finding_above_info_under_a_strict_policy(self) -> None:
        report = analyse("clean_app:app", POLICY)
        assert [(f.slug, f.message) for f in report.findings if f.severity > Severity.INFO] == []

    def test_app_rules_ran(self) -> None:
        report = analyse("clean_app:app")
        skipped = {s.slug for s in report.rules_skipped}
        assert "permissive-cors" not in skipped and "debug-enabled" not in skipped
        assert report.target.kind == "fastapi-app"
        assert report.target.title == "Clean API"
        assert report.checks_performed > 0

    def test_explicit_operation_ids_are_not_flagged_as_unstable(self) -> None:
        assert only(analyse("clean_app:app"), "unstable-operation-id") == []

    def test_static_route_before_parametrised_route_is_not_shadowed(self) -> None:
        assert only(analyse("clean_app:app"), "shadowed-route") == []


@pytest.fixture(scope="module")
def report() -> Any:
    return analyse("messy_app:app")


class TestMessyApp:
    @pytest.mark.parametrize(
        "slug",
        [
            "duplicate-operation-id",
            "ambiguous-path-templates",
            "shadowed-route",
            "route-not-in-schema",
            "permissive-cors",
            "debug-enabled",
            "sensitive-schema-fields",
            "sensitive-query-parameter",
            "insecure-transport",
            "ambiguous-request-body",
            "unauthenticated-operation",
            "missing-response-schema",
            "missing-description",
        ],
    )
    def test_expected_findings_are_present(self, report: Any, slug: str) -> None:
        assert slug in slugs(report)

    def test_shadowed_route_is_proven_with_the_apps_own_matcher(self, report: Any) -> None:
        (finding,) = only(report, "shadowed-route")
        assert finding.kind is FindingKind.DEFECT and finding.severity is Severity.HIGH
        assert "/items/me" in finding.message and "/items/{item_id}" in finding.message
        assert finding.location.file is not None and finding.location.file.endswith("messy_app.py")
        assert finding.location.line is not None

    def test_cors_wildcard_with_credentials_is_high_but_a_warning_not_a_defect(self, report: Any) -> None:
        (finding,) = only(report, "permissive-cors")
        assert finding.severity is Severity.HIGH and finding.kind is FindingKind.WARNING
        assert finding.evidence["allow_credentials"] is True

    def test_hidden_route_is_reported_as_unverifiable(self, report: Any) -> None:
        (finding,) = only(report, "route-not-in-schema")
        assert finding.kind is FindingKind.UNVERIFIABLE and "POST /items" in finding.message

    def test_findings_point_at_the_handler_source_not_at_json(self, report: Any) -> None:
        located = list(only(report, "duplicate-operation-id"))
        assert located and all(f.location.file and f.location.file.endswith("messy_app.py") for f in located)
        assert all(f.location.handler and "messy_app" in f.location.handler for f in located)

    def test_credential_in_response_model_is_high_and_cpf_is_medium(self, report: Any) -> None:
        by_property = {f.evidence["property"]: f.severity for f in only(report, "sensitive-schema-fields")}
        assert by_property == {"hashed_password": Severity.HIGH, "cpf": Severity.MEDIUM}

    def test_gate_fails_at_default_threshold(self, report: Any) -> None:
        assert report.exit_code(Severity.HIGH) == 1


class TestRouteIntrospection:
    def test_mounts_websockets_and_plain_routes(self) -> None:
        report = analyse("mounted_app:app")
        assert [f.evidence["mount"] for f in only(report, "mounted-app-not-analyzed")] == ["/v2"]
        hidden = {f.evidence["path"]: f.evidence["reason"] for f in only(report, "route-not-in-schema")}
        assert "/ws" in hidden and "WebSocket" in hidden["/ws"]
        assert "/metrics" in hidden and "plain Starlette" in hidden["/metrics"]
        assert "/docs" not in hidden and "/openapi.json" not in hidden  # FastAPI's own routes

    def test_allow_paths_option(self) -> None:
        table = {"rules": {"route-not-in-schema": {"allow-paths": ["/ws", "/metrics"]}}}
        assert only(analyse("mounted_app:app", table), "route-not-in-schema") == []

    def test_docs_disabled_routes_do_not_matter(self) -> None:
        app = FastAPI(docs_url=None, redoc_url=None, openapi_url="/api/openapi.json")
        report = QualityGate().analyze_app(app)
        assert only(report, "route-not-in-schema") == []


class TestShadowedRoutes:
    def build(self, *paths: str) -> FastAPI:
        app = FastAPI()
        for index, path in enumerate(paths):
            app.add_api_route(path, lambda: None, methods=["GET"], name=f"h{index}")
        return app

    def test_static_after_parametrised_is_shadowed(self) -> None:
        (finding,) = only(QualityGate().analyze_app(self.build("/u/{x}", "/u/me")), "shadowed-route")
        assert "/u/me" in finding.message

    def test_int_converter_does_not_capture_literals(self) -> None:
        assert only(QualityGate().analyze_app(self.build("/u/{x:int}", "/u/me")), "shadowed-route") == []

    def test_path_converter_spans_segments(self) -> None:
        assert only(QualityGate().analyze_app(self.build("/files/{p:path}", "/files/a/b/c")), "shadowed-route")

    def test_duplicate_registration_of_the_same_path(self) -> None:
        assert only(QualityGate().analyze_app(self.build("/a", "/a")), "shadowed-route")

    def test_different_methods_do_not_shadow(self) -> None:
        app = FastAPI()
        app.add_api_route("/u/{x}", lambda: None, methods=["POST"])
        app.add_api_route("/u/me", lambda: None, methods=["GET"])
        assert only(QualityGate().analyze_app(app), "shadowed-route") == []

    def test_different_segment_counts_do_not_shadow(self) -> None:
        assert only(QualityGate().analyze_app(self.build("/u/{x}", "/u/me/extra")), "shadowed-route") == []


class TestCorsRule:
    def app_with(self, **cors: Any) -> FastAPI:
        app = FastAPI()
        app.add_middleware(CORSMiddleware, **cors)
        return app

    @pytest.mark.parametrize(
        ("options", "severity", "kind"),
        [
            ({"allow_origins": ["*"], "allow_credentials": True}, Severity.HIGH, FindingKind.WARNING),
            ({"allow_origin_regex": ".*", "allow_credentials": True}, Severity.HIGH, FindingKind.WARNING),
            ({"allow_origins": ["*"]}, Severity.LOW, FindingKind.RECOMMENDATION),
        ],
    )
    def test_permissive_configurations(self, options: dict[str, Any], severity: Severity, kind: FindingKind) -> None:
        (finding,) = only(QualityGate().analyze_app(self.app_with(**options)), "permissive-cors")
        assert (finding.severity, finding.kind) == (severity, kind)

    @pytest.mark.parametrize(
        "options",
        [
            {"allow_origins": ["https://a.example"], "allow_credentials": True},
            {"allow_origin_regex": r"https://.*\.example\.com", "allow_credentials": True},
            {},
        ],
    )
    def test_restrictive_configurations(self, options: dict[str, Any]) -> None:
        assert only(QualityGate().analyze_app(self.app_with(**options)), "permissive-cors") == []

    def test_no_cors_middleware_at_all(self) -> None:
        assert only(QualityGate().analyze_app(FastAPI()), "permissive-cors") == []

    def test_the_documented_starlette_behaviour_is_real(self) -> None:
        """The rule's explanation claims Starlette reflects any origin; verify it."""
        from starlette.testclient import TestClient

        app = self.app_with(allow_origins=["*"], allow_credentials=True)

        @app.get("/x")
        def handler() -> dict[str, bool]:
            return {"ok": True}

        # The Cookie header makes the assertion hold on old and new Starlette alike (see the rule's text).
        response = TestClient(app).get("/x", headers={"Origin": "https://evil.example", "Cookie": "session=1"})
        assert response.headers["access-control-allow-origin"] == "https://evil.example"
        assert response.headers["access-control-allow-credentials"] == "true"


class TestDebugRule:
    def test_debug_true(self) -> None:
        (finding,) = only(QualityGate().analyze_app(FastAPI(debug=True)), "debug-enabled")
        assert finding.severity is Severity.MEDIUM

    def test_debug_false(self) -> None:
        assert only(QualityGate().analyze_app(FastAPI()), "debug-enabled") == []


class TestAuthentication:
    def test_security_dependencies_appear_in_the_contract(self) -> None:
        app = FastAPI()
        oauth = OAuth2PasswordBearer(tokenUrl="t")

        @app.delete("/a", dependencies=[Depends(oauth)])
        def secured() -> None: ...

        @app.post("/b")
        def open_() -> None: ...

        report = QualityGate(config({"policies": {"require-security": "mutating"}})).analyze_app(app)
        (finding,) = only(report, "unauthenticated-operation")
        assert finding.location.operation_label() == "POST /b"

    def test_custom_header_checks_are_invisible_to_the_contract(self) -> None:
        """Documented limitation: auth done with a plain Header() is not declared."""
        app = FastAPI()

        def check(x_token: str = Header()) -> None: ...

        @app.post("/a", dependencies=[Depends(check)])
        def handler() -> None: ...

        report = QualityGate(config({"policies": {"require-security": "mutating"}})).analyze_app(app)
        assert only(report, "unauthenticated-operation")

    def test_api_key_header_scheme_is_declared(self) -> None:
        app = FastAPI()

        @app.post("/a", dependencies=[Depends(APIKeyHeader(name="X-Key"))])
        def handler() -> None: ...

        report = QualityGate(config({"policies": {"require-security": "mutating"}})).analyze_app(app)
        assert only(report, "unauthenticated-operation") == []


class Inner(BaseModel):
    api_key: str


class Outer(BaseModel):
    inner: Inner


class Optional_(BaseModel):
    a: int | None = None


class TestPydanticModels:
    def test_response_model_with_nested_secret(self) -> None:
        app = FastAPI()

        @app.get("/x", response_model=Outer)
        def handler() -> Outer: ...

        (finding,) = only(QualityGate().analyze_app(app), "sensitive-schema-fields")
        assert finding.evidence["schema"] == "Inner"

    def test_optional_fields_produce_valid_documents(self) -> None:
        app = FastAPI()

        @app.post("/x", response_model=Optional_)
        def handler(m: Optional_) -> Optional_: ...

        report = QualityGate().analyze_app(app)
        assert only(report, "invalid-structure") == [] and only(report, "unresolved-ref") == []


class TestLoadingApps:
    def test_import_errors_are_reported_cleanly(self, tmp_path: Path) -> None:
        (tmp_path / "boom_app.py").write_text("raise RuntimeError('boom')\n", encoding="utf-8")
        with pytest.raises(AppLoadError, match="RuntimeError: boom"):
            load_app("boom_app:app", app_dir=str(tmp_path))
        assert "boom_app" not in sys.modules

    def test_system_exit_in_user_code_does_not_kill_us(self, tmp_path: Path) -> None:
        (tmp_path / "exit_app.py").write_text("import sys\nsys.exit(3)\n", encoding="utf-8")
        with pytest.raises(AppLoadError, match="SystemExit"):
            load_app("exit_app:app", app_dir=str(tmp_path))

    @pytest.mark.parametrize(
        "bad", ["no_colon", "a:b:c", "../x:app", "a b:app", ":app", "pkg.:app", "pkg:app()", "os:system; ls"]
    )
    def test_invalid_import_strings_are_rejected_before_importing(self, bad: str) -> None:
        with pytest.raises(AppLoadError, match="not a valid import string"):
            load_app(bad)

    def test_missing_attribute(self) -> None:
        with pytest.raises(AppLoadError, match="no attribute 'nope'"):
            load_app("clean_app:nope", app_dir=str(APPS))

    def test_factory_option(self, tmp_path: Path) -> None:
        (tmp_path / "factory_app.py").write_text(
            "from fastapi import FastAPI\ndef make():\n    return FastAPI(title='F')\n", encoding="utf-8"
        )
        app = load_app("factory_app:make", app_dir=str(tmp_path), factory=True)
        assert QualityGate().analyze_app(app).target.title == "F"

    def test_non_fastapi_objects_are_rejected(self) -> None:
        with pytest.raises(AppLoadError, match="not a FastAPI application"):
            inspect_app(object())

    def test_openapi_failures_are_reported(self) -> None:
        class Broken:
            routes: list[Any] = []

            def openapi(self) -> dict[str, Any]:
                raise ValueError("bad schema")

        with pytest.raises(AppLoadError, match="bad schema"):
            inspect_app(Broken())

    def test_python_warnings_from_schema_generation_become_notes(self) -> None:
        app = FastAPI()
        app.add_api_route("/a", lambda: None, methods=["GET"], operation_id="dup")
        app.add_api_route("/b", lambda: None, methods=["GET"], operation_id="dup")
        report = QualityGate().analyze_app(app)
        assert any("Duplicate Operation ID" in note for note in report.notes)
        assert len(only(report, "duplicate-operation-id")) == 2


class TestSourcePaths:
    def test_source_paths_are_absolute_and_normalised_even_for_relative_app_dirs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Regression: ``--app-dir tests/fixtures/apps`` produced ``C:\\cwd\\tests/fixtures/apps\\x.py``."""
        import os

        monkeypatch.chdir(APPS.parents[2])
        app = load_app("messy_app:app", app_dir="tests/fixtures/apps")
        report = QualityGate().analyze_app(app, name="messy_app:app")
        files = {f.location.file for f in report.findings if f.location.file}
        assert files
        for file in files:
            assert os.path.isabs(file) and file == os.path.normpath(file)
        assert report.target.file == os.path.normpath(os.path.abspath(report.target.file or ""))


class TestApplicationLevelLocations:
    """Regression: CORS and debug findings had no location at all."""

    def test_debug_and_cors_point_at_the_source_lines(self) -> None:
        app = load_app("messy_app:app", app_dir=str(APPS))
        report = QualityGate().analyze_app(app, name="messy_app:app")
        source = (APPS / "messy_app.py").read_text("utf-8").splitlines()
        (debug,) = only(report, "debug-enabled")
        (cors,) = only(report, "permissive-cors")
        for finding, needle in ((debug, "debug=True"), (cors, "CORSMiddleware")):
            assert finding.location.file is not None and finding.location.file.endswith("messy_app.py")
            assert finding.location.line is not None
            assert needle in source[finding.location.line - 1]

    def test_file_is_known_even_when_the_line_cannot_be_found(self, tmp_path: Path) -> None:
        (tmp_path / "dyn_app.py").write_text(
            "from fastapi import FastAPI\nflag = True\napp = FastAPI(**{'debug': flag})\n", encoding="utf-8"
        )
        app = load_app("dyn_app:app", app_dir=str(tmp_path))
        (debug,) = only(QualityGate().analyze_app(app, name="dyn_app:app"), "debug-enabled")
        assert debug.location.file is not None and debug.location.file.endswith("dyn_app.py")
        assert debug.location.line is None

    def test_analysing_source_never_executes_it(self, tmp_path: Path) -> None:
        marker = tmp_path / "executed.txt"
        (tmp_path / "ok_app.py").write_text(
            "from fastapi import FastAPI\napp = FastAPI(debug=True)\n", encoding="utf-8"
        )
        from fastapi_quality_gate.integrations.fastapi import _source_lines

        poisoned = tmp_path / "poison.py"
        poisoned.write_text(f"open({str(marker)!r}, 'w').write('x')\nFastAPI(debug=True)\n", encoding="utf-8")
        assert _source_lines(str(poisoned))[0] == 2
        assert not marker.exists()

    def test_unreadable_or_invalid_source_is_tolerated(self, tmp_path: Path) -> None:
        from fastapi_quality_gate.integrations.fastapi import _source_lines

        broken = tmp_path / "broken.py"
        broken.write_text("def (:\n", encoding="utf-8")
        assert _source_lines(str(broken)) == (None, [])
        assert _source_lines(str(tmp_path / "missing.py")) == (None, [])
        assert _source_lines(None) == (None, [])
