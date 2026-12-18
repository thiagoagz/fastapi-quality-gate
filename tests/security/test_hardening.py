"""The analyser itself must be safe to run on hostile input."""

from __future__ import annotations

import json
import socket
import time
from pathlib import Path
from typing import Any

import pytest

from fastapi_quality_gate import InputError, QualityGate
from fastapi_quality_gate.cli import main
from fastapi_quality_gate.config import parse_config
from fastapi_quality_gate.rules import all_metas
from helpers import op, run, slugs, spec


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail loudly (and record) if anything tries to open a socket."""
    attempts: list[str] = []

    def refuse(*args: Any, **kwargs: Any) -> Any:
        attempts.append(repr(args))
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    return attempts


class TestNoNetworkNoExternalRefs:
    @pytest.mark.parametrize(
        "ref",
        [
            "http://169.254.169.254/latest/meta-data",
            "https://evil.example/schema.json#/X",
            "file:///etc/passwd",
            "//evil.example/x.json",
            "other.json#/components/schemas/X",
            "../../../etc/passwd",
            "C:\\Windows\\win.ini",
        ],
    )
    def test_external_refs_are_reported_and_never_followed(
        self, ref: str, no_network: list[str], tmp_path: Path
    ) -> None:
        document = spec(
            {"/x": {"post": op(requestBody={"content": {"application/json": {"schema": {"$ref": ref}}}})}},
        )
        report = run(document)
        assert "external-ref-not-followed" in slugs(report)
        assert no_network == []

    def test_a_sibling_file_named_by_ref_is_not_read(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        secret = tmp_path / "secret.json"
        secret.write_text('{"type": "string", "description": "TOP-SECRET-MARKER"}', encoding="utf-8")
        api = tmp_path / "api.json"
        api.write_text(
            json.dumps(
                spec(
                    {
                        "/x": {
                            "post": op(
                                requestBody={"content": {"application/json": {"schema": {"$ref": "secret.json"}}}}
                            )
                        }
                    }
                )
            ),
            encoding="utf-8",
        )
        opened: list[str] = []
        real_open = Path.open

        def spy(self: Path, *args: Any, **kwargs: Any) -> Any:
            opened.append(self.name)
            return real_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", spy)
        report = QualityGate().analyze_openapi(api)
        assert "secret.json" not in opened
        assert "TOP-SECRET-MARKER" not in repr(report)

    def test_urls_are_not_accepted_as_input_paths(self, no_network: list[str]) -> None:
        for url in ("http://example.com/openapi.json", "https://example.com/openapi.json", "ftp://x/y"):
            with pytest.raises(InputError, match="URL"):
                QualityGate().analyze_openapi(url)
        assert no_network == []

    def test_whole_pipeline_runs_with_the_network_disabled(self, no_network: list[str]) -> None:
        run(spec({"/x": {"get": op()}}))
        assert no_network == []


class TestInputLimits:
    def test_oversized_file_is_rejected_before_parsing(self, tmp_path: Path) -> None:
        big = tmp_path / "big.json"
        big.write_text(" " * 2048 + "{}", encoding="utf-8")
        with pytest.raises(InputError, match="above the"):
            QualityGate(parse_config({"max-input-bytes": 1024}, all_metas())).analyze_openapi(big)

    def test_the_limit_is_enforced_while_reading_not_after(self, tmp_path: Path) -> None:
        """A file that grows past its stat() size (or lies about it) must still be cut off."""
        from fastapi_quality_gate.document import load_file

        path = tmp_path / "x.json"
        path.write_text("[" + "0," * 5000 + "0]", encoding="utf-8")
        with pytest.raises(InputError):
            load_file(path, max_bytes=100)

    def test_deeply_nested_json_is_rejected_without_recursion_error(self, tmp_path: Path) -> None:
        path = tmp_path / "deep.json"
        path.write_text("[" * 50_000 + "]" * 50_000, encoding="utf-8")
        with pytest.raises(InputError):
            QualityGate().analyze_openapi(path)

    def test_deeply_nested_yaml_is_rejected(self, tmp_path: Path) -> None:
        path = tmp_path / "deep.yaml"
        path.write_text("a:\n" + "".join(f"{' ' * i}b:\n" for i in range(1, 400)), encoding="utf-8")
        with pytest.raises(InputError):
            QualityGate().analyze_openapi(path)

    def test_yaml_alias_bomb_is_rejected_quickly(self, tmp_path: Path) -> None:
        lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
        lines += [f"a{i}: &a{i} [{', '.join(f'*a{i - 1}' for _ in range(10))}]" for i in range(1, 12)]
        path = tmp_path / "bomb.yaml"
        path.write_text(
            "openapi: 3.1.0\ninfo: {title: t, version: '1'}\npaths: {}\nx:\n  " + "\n  ".join(lines) + "\n",
            encoding="utf-8",
        )
        started = time.perf_counter()
        with pytest.raises(InputError):
            QualityGate().analyze_openapi(path)
        assert time.perf_counter() - started < 10

    def test_alias_bomb_through_the_cli_exits_two(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tmp_path)
        lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
        lines += [f"a{i}: &a{i} [{', '.join(f'*a{i - 1}' for _ in range(10))}]" for i in range(1, 12)]
        (tmp_path / "bomb.yaml").write_text(
            "openapi: 3.1.0\ninfo: {title: t, version: '1'}\npaths: {}\nx:\n  " + "\n  ".join(lines) + "\n",
            encoding="utf-8",
        )
        assert main(["check", "--openapi", "bomb.yaml", "--no-config", "-q"]) == 2

    @pytest.mark.parametrize("payload", ['{"a": 1, "a": 2}', '{"a": NaN}', '{"a": Infinity}'])
    def test_ambiguous_json_is_rejected(self, payload: str, tmp_path: Path) -> None:
        path = tmp_path / "x.json"
        path.write_text(payload, encoding="utf-8")
        with pytest.raises(InputError):
            QualityGate().analyze_openapi(path)

    def test_duplicate_yaml_keys_are_rejected(self, tmp_path: Path) -> None:
        path = tmp_path / "x.yaml"
        path.write_text("openapi: 3.1.0\nopenapi: 3.0.0\n", encoding="utf-8")
        with pytest.raises(InputError, match="duplicate"):
            QualityGate().analyze_openapi(path)

    @pytest.mark.parametrize(
        "payload",
        [
            "!!python/object/apply:os.system ['echo pwned']",
            "!!python/name:os.system",
            "!!python/object/new:subprocess.Popen [[calc]]",
        ],
    )
    def test_yaml_tags_cannot_execute_code(self, payload: str, tmp_path: Path) -> None:
        path = tmp_path / "evil.yaml"
        path.write_text(f"openapi: 3.1.0\nx: {payload}\n", encoding="utf-8")
        with pytest.raises(InputError):
            QualityGate().analyze_openapi(path)

    def test_binary_and_non_utf8_input(self, tmp_path: Path) -> None:
        path = tmp_path / "x.json"
        path.write_bytes(b"\xff\xfe\x00\x01garbage")
        with pytest.raises(InputError):
            QualityGate().analyze_openapi(path)

    def test_directory_and_missing_paths(self, tmp_path: Path) -> None:
        for target in (tmp_path, tmp_path / "missing.json"):
            with pytest.raises(InputError):
                QualityGate().analyze_openapi(target)

    def test_empty_file(self, tmp_path: Path) -> None:
        path = tmp_path / "empty.json"
        path.write_text("", encoding="utf-8")
        with pytest.raises(InputError):
            QualityGate().analyze_openapi(path)

    def test_top_level_must_be_an_object(self, tmp_path: Path) -> None:
        path = tmp_path / "x.json"
        path.write_text("[1, 2, 3]", encoding="utf-8")
        with pytest.raises(InputError):
            QualityGate().analyze_openapi(path)


class TestRobustnessOnMalformedDocuments:
    """Wrong types must produce findings or clean errors, never tracebacks."""

    @pytest.mark.parametrize(
        "document",
        [
            {"openapi": "3.1.0", "paths": []},
            {"openapi": "3.1.0", "paths": {"/x": []}},
            {"openapi": "3.1.0", "paths": {"/x": {"get": "no"}}},
            {"openapi": "3.1.0", "paths": {"/x": {"get": {"responses": []}}}},
            {"openapi": "3.1.0", "paths": {"/x": {"get": {"parameters": "q", "responses": {}}}}},
            {"openapi": "3.1.0", "paths": {"/x": {"get": {"parameters": [None, 1, {"name": 3}], "responses": {}}}}},
            {"openapi": "3.1.0", "paths": {"/x": {"get": {"security": "jwt", "responses": {}}}}},
            {"openapi": "3.1.0", "paths": {"/x": {"get": {"security": [None, "a", {"a": "b"}], "responses": {}}}}},
            {"openapi": "3.1.0", "components": {"schemas": []}, "paths": {}},
            {"openapi": "3.1.0", "components": {"schemas": {"A": "x", "B": None, "C": 3}}, "paths": {}},
            {"openapi": "3.1.0", "components": {"schemas": {"A": {"properties": []}}}, "paths": {}},
            {
                "openapi": "3.1.0",
                "components": {"schemas": {"A": {"properties": {"p": 1}, "required": "p"}}},
                "paths": {},
            },
            {"openapi": "3.1.0", "servers": "http://x", "paths": {}},
            {"openapi": "3.1.0", "servers": [None, {"url": 3}], "paths": {}},
            {"openapi": 3, "paths": {}},
            {"openapi": None},
            {
                "openapi": "3.1.0",
                "paths": {
                    "/x": {"get": {"responses": {"200": {"content": {"application/json": {"schema": {"$ref": 5}}}}}}}
                },
            },
            {"openapi": "3.1.0", "paths": {"/x": {"get": {"responses": {"200": {"$ref": "#/nope"}}}}}},
            {},
        ],
    )
    def test_no_exceptions(self, document: dict[str, Any]) -> None:
        report = run(document)
        assert report.findings is not None
        main_doc = {**document}
        # comparing a malformed document against itself must not crash either
        if main_doc.get("openapi") in {"3.1.0", "3.0.3"}:
            QualityGate().compare(main_doc, main_doc)

    def test_self_referential_ref_chain_terminates(self) -> None:
        document = spec(
            {
                "/x": {
                    "get": op(
                        responses={
                            "200": {
                                "description": "d",
                                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/A"}}},
                            }
                        }
                    )
                }
            },
            {"schemas": {"A": {"$ref": "#/components/schemas/B"}, "B": {"$ref": "#/components/schemas/A"}}},
        )
        assert "unresolved-ref" in slugs(run(document)) or run(document) is not None
        QualityGate().compare(document, document)

    def test_wide_documents_do_not_blow_up(self) -> None:
        paths = {f"/r{i}/{{id}}": {m: op(operationId=f"{m}_{i}") for m in ("get", "put", "delete")} for i in range(500)}
        started = time.perf_counter()
        report = run(spec(paths))
        assert time.perf_counter() - started < 30
        assert report.checks_performed > 1500


class TestOutputNeverLeaksSecrets:
    def test_example_secrets_in_the_document_are_not_echoed(self) -> None:
        secret = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
        document = spec(
            {
                "/x": {
                    "get": op(
                        parameters=[
                            {
                                "name": "api_key",
                                "in": "query",
                                "example": secret,
                                "schema": {"type": "string", "default": secret},
                            }
                        ]
                    )
                }
            },
            {"securitySchemes": {"k": {"type": "apiKey", "in": "header", "name": "X", "x-example": secret}}},
            servers=[{"url": f"https://user:{secret}@api.example.com"}],
        )
        report = run(document)
        from fastapi_quality_gate.reports import render

        for fmt in ("text", "json", "sarif"):
            assert secret not in render(report, fmt, fail_on=None, verbose=True), fmt

    def test_credentials_embedded_in_server_urls_are_redacted(self) -> None:
        document = spec({"/x": {"get": op()}}, servers=[{"url": "http://admin:hunter2@api.example.com/v1"}])
        report = run(document)
        assert "insecure-transport" in slugs(report)
        from fastapi_quality_gate.reports import render

        assert all(
            "hunter2" not in render(report, fmt, fail_on=None, verbose=True) for fmt in ("text", "json", "sarif")
        )
