# verispec

**Deterministic Security Verification, Spec Compliance Harness & Signed Registry for MCP Servers and AI Agent Skills.**

`verispec` runs with **$0.00 infrastructure cost** and **zero external runtime dependencies** (Python 3.11+ standard library only).

## Quickstart

### 1. Audit an MCP Server or Agent Skill
```bash
python -m core.auditor examples/clean-mcp-server \
  --id clean-reference-mcp \
  --name "Clean Reference MCP" \
  --type mcp-server \
  --repo-url "https://github.com/cn2-dev/verispec" \
  --commit-sha "abc1234" \
  --spec-version "2026-07-mcp"
```

### 2. Run Unit Tests
```bash
python -m unittest discover -s tests -v
```

### 3. Verify Attestations & Build Static Registry
```bash
python -m core.build_registry
```
Outputs:
- `dist/api/v1/registry.json` — Machine-readable verified index
- `dist/llms.txt` — AI-agent-readable index

## Repository Structure
- `vision/` — Thesis, compounding flywheel, IP/engine boundary, and monetization waterfall
- `schemas/` — Canonical JSON Schema (`attestation-record.schema.json`)
- `core/` — Zero-dependency Python 3.11+ auditor and registry builder
- `registry/records/` — Signed, tamper-evident SHA-256 attestation records
- `examples/` — Reference MCP server and agent skill fixtures
- `tests/` — `unittest` verification suite
