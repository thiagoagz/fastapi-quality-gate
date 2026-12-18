<div align="right">

[English](README.md) · **Português (Brasil)**

</div>

# FastAPI Quality Gate

**A camada de controle de qualidade para FastAPI.**

[![CI](https://github.com/thiagoagz/fastapi-quality-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/thiagoagz/fastapi-quality-gate/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Status: alpha](https://img.shields.io/badge/status-alpha-orange)
![Types: mypy strict](https://img.shields.io/badge/types-mypy%20strict-informational)

O FastAPI Quality Gate (`fqg`) analisa o contrato OpenAPI de uma aplicação FastAPI, confere a segurança
*declarada* nele contra as políticas que você define e compara duas versões de um contrato para dizer
quais mudanças quebram os clientes. É um complemento ao FastAPI: nunca altera o comportamento da sua
aplicação, não adiciona middleware nem dependência de runtime ao seu serviço.

> **Status: 0.1.0, ainda não publicado.** Tudo abaixo funciona a partir de um clone local; nada foi
> enviado ao PyPI. Veja [Instalação](#instalação) e [docs/releasing.md](docs/releasing.md).

## O que ele faz

| Área | O que você recebe |
|---|---|
| **A. Qualidade da API** | `operationId` duplicado, rotas ambíguas ou sombreadas, divergência de parâmetros de caminho, `GET` com corpo, schemas inconsistentes, respostas sem schema, rotas ocultas, sub-apps montados que não podem ser analisados. Uma rota sem `response_model` **não** é tratada como erro. |
| **B. Política de segurança declarativa** | Esquemas de segurança não definidos, operações que violam a *sua* política `require-security`, campos parecidos com credenciais em respostas, segredos na query string, servidores `http://` em texto puro, CORS aberto com credenciais, `debug=True`. Os achados são rotulados como `defect`, `policy-violation`, `warning`, `recommendation` ou `unverifiable`. |
| **C. Governança de contrato** | Um diff semântico de OpenAPI com três classes - **breaking**, **potencialmente breaking** e **non-breaking** - sensível à direção (uma requisição só pode ampliar, uma resposta só pode estreitar). Quando o impacto não pode ser determinado estaticamente, a mudança é *potencialmente breaking*. |

São 25 regras e 42 tipos de mudança de contrato, cada um com id estável (`FQG101`), slug estável,
severidade, evidência, localização, explicação e sugestão de correção - veja [docs/rules.md](docs/rules.md)
(em inglês).

### O que ele deliberadamente não faz

* **Não** diz que uma API é "segura" ou "vulnerável". Um esquema OAuth2 declarado é uma afirmação em
  um documento, não prova de que o servidor a aplica. O FQG reporta o que o contrato e o objeto da
  aplicação declaram. Ele não substitui um teste de intrusão nem uma revisão de segurança.
* Não executa sua API, não envia requisições e não segue `$ref` externos. Nenhum acesso à rede, nunca.
* Não modifica seus arquivos.

## Instalação

A partir de um clone (Python 3.11+):

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install .            # runtime: apenas PyYAML
.venv\Scripts\python.exe -m pip install ".[dev]"     # + ferramentas de teste, lint e tipos
```

No Linux/macOS use `.venv/bin/python`. O extra `fastapi` só registra a versão mínima do FastAPI para o
modo `--app`; o FQG importa o FastAPI do *seu* ambiente e nunca o fixa.

## Início rápido

```powershell
# 1. Analise um documento OpenAPI exportado (JSON ou YAML). Nada é importado ou executado.
fqg check --openapi openapi.json

# 2. Analise a aplicação em código (mais rico: arquivo/linha do handler, CORS, rotas ocultas).
#    ATENÇÃO: isso importa o seu módulo, o que executa o código de nível superior dele.
fqg check --app meupacote.main:app

# 3. Compare dois contratos; falhe em mudanças breaking.
fqg compare --base lancado/openapi.json --target openapi.json

# 4. Saída legível por máquina
fqg check --openapi openapi.json --format json  -o fqg-report.json
fqg check --openapi openapi.json --format sarif -o fqg.sarif
```

Saída real (da aplicação de teste "messy", abreviada; as mensagens do FQG são em inglês):

```text
FastAPI Quality Gate 0.1.0 - analysis
Target: messy_app:app (OpenAPI 3.1.0)

HIGH     FQG113 shadowed-route [defect]
    tests\fixtures\apps\messy_app.py:37  GET /items/me
    GET /items/me is unreachable: /items/{item_id} (messy_app.read_item) is registered first and matches it.
    fix: Register the static route before the parametrised one, or give the parameter a converter such as {id:int}.

HIGH     FQG207 permissive-cors [warning]
    CORS trusts every origin with allow_credentials=True: any website can make credentialed cross-origin requests and read the responses.
    fix: List the exact trusted origins in allow_origins and keep allow_credentials=True only if needed.
...
Gate: FAILED - 7 finding(s) at or above HIGH (fail-on = high).
```

### Códigos de saída

| Código | Significado |
|---|---|
| `0` | Análise concluída; nenhum achado na severidade `fail-on` ou acima. |
| `1` | Análise concluída; ao menos um achado na severidade `fail-on` ou acima (padrão `high`). |
| `2` | Erro: entrada inválida, configuração inválida, falha de importação ou erro interno. |

`--fail-on none` nunca falha por achados (erros ainda saem com `2`).

## Uso como biblioteca

```python
from fastapi_quality_gate import QualityGate, Severity

gate = QualityGate()
report = gate.analyze_openapi("openapi.json")
for finding in report.findings:
    print(finding.severity.name, finding.rule_id, finding.message)

changes = gate.compare("lancado.json", "openapi.json")
raise SystemExit(changes.exit_code(Severity.HIGH))
```

Regras customizadas são registradas explicitamente (`QualityGate(extra_rules=[...])`); nada é descoberto
nem carregado automaticamente. Veja [examples/custom_rule.py](examples/custom_rule.py).

## Configuração

`[tool.fqg]` no `pyproject.toml` (ou um arquivo TOML avulso com as mesmas chaves no nível superior):

```toml
[tool.fqg]
fail-on = "high"

[tool.fqg.policies]
require-security = "mutating"                 # off | mutating | all
public-operations = ["POST /token"]

[tool.fqg.rules]
missing-summary = true                        # liga uma regra desligada por padrão
[tool.fqg.rules.permissive-cors]
severity = "critical"                         # reclassifica uma regra

[[tool.fqg.exclude]]                          # supressão justificada: o motivo é obrigatório
rule = "route-not-in-schema"
path = "/metrics"
reason = "Endpoint do Prometheus, intencionalmente fora do contrato."
```

Configuração inválida é um erro (código `2`) com o arquivo, a chave e uma sugestão - nunca é ignorada
em silêncio. Referência completa: [docs/configuration.md](docs/configuration.md) (em inglês).

## Documentação

A documentação detalhada está em inglês:

| | |
|---|---|
| [docs/cli.md](docs/cli.md) | Todos os comandos e opções |
| [docs/configuration.md](docs/configuration.md) | Referência do `[tool.fqg]` |
| [docs/rules.md](docs/rules.md) | Todas as regras (geradas a partir do código) |
| [docs/contract-diff.md](docs/contract-diff.md) | Como as mudanças são classificadas |
| [docs/ci.md](docs/ci.md) | GitHub Actions, GitLab CI, Docker, pre-commit |
| [docs/reports.md](docs/reports.md) | Saída em texto, JSON (schema) e SARIF |
| [docs/compatibility.md](docs/compatibility.md) | O que foi realmente testado |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | Escalabilidade medida |
| [ARCHITECTURE.md](ARCHITECTURE.md) · [RESEARCH.md](RESEARCH.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) | Documentos do projeto |

## Limitações conhecidas

Veja [docs/limitations.md](docs/limitations.md). Resumindo: a análise estática de um contrato não enxerga
a lógica de autorização escrita em código; apenas OpenAPI 3.0.x/3.1.x são analisados; os `$ref` precisam
ser locais (`#/...`); o modo `--app` executa a sua importação.

## Licença

MIT - veja [LICENSE](LICENSE).
