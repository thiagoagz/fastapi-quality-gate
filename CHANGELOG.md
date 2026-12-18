# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - not yet released

First version; nothing has been published.

### Added
- `fqg check` for OpenAPI 3.0/3.1 documents (JSON/YAML) and, with `--app`, FastAPI application objects.
- 25 rules in four groups (structure, quality, declarative security policy, application inspection),
  each with a stable id and slug, severity, kind, evidence, location, explanation and fix.
- `fqg compare`: direction-aware semantic OpenAPI diff with 42 change types classified as breaking,
  potentially breaking or non-breaking.
- Configuration through `[tool.fqg]` with validation, per-rule settings, policies, command-line
  overrides and justified exclusions.
- Reports: text, JSON (versioned, with a shipped JSON Schema) and SARIF 2.1.0.
- Programmatic API (`QualityGate`) and explicit registration of custom rules.
- `fqg rules`, `fqg explain`, `fqg schema`.
- Documentation, examples, GitHub Actions workflows (CI and a manual release workflow), pre-commit
  configuration, reproducible benchmark and compatibility-matrix scripts.

### Security
- No network access, no execution of analysed content, bounded input size/depth/expansion,
  terminal-escape neutralisation, URL-credential redaction.
