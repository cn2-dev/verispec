# 02 — Compounding Flywheel

`verispec` is designed as a self-reinforcing, 5-stage infrastructure flywheel that compounds trust, dataset depth, and distribution over time.

```
[1. Acquire / Audit] ──> [2. Verify & Sign] ──> [3. Index & Distribute]
         ^                                                  │
         │                                                  v
[5. Reinvest] <────────── [4. Route & Meter] <──────────────┘
```

## Stage 1: Acquire / Audit
- Ingest public and submitted MCP servers (`mcp.json`, `package.json`, `pyproject.toml`, source files) and Agent Skills (`SKILL.md`).
- Run deterministic static security & spec-compliance checks locally or in CI with `$0` infrastructure cost.

## Stage 2: Verify & Sign
- Compute a deterministic `security_score` (`0–100`), populate `checks_passed` and `risk_flags`, and generate a canonical `attestation_sha256` digest.
- Persist the immutable record to `registry/records/<id>.json`.

## Stage 3: Index & Distribute
- `core/build_registry.py` validates every record's `attestation_sha256` integrity and compiles static outputs:
  - `dist/api/v1/registry.json` for programmatic consumers and gateways.
  - `dist/llms.txt` for AI agents and LLM-native discovery.
- Host statically on GitHub Pages / free static CDN with zero server maintenance.

## Stage 4: Route & Meter
- Agents, IDEs, and enterprise proxies query `/api/v1/registry.json` or `/llms.txt` to route tool calls only to verified, high-scoring artifacts.
- Once capital buckets are filled, optional metered execution gateways and B2B verification badges monetize high-volume routing.

## Stage 5: Reinvest
- Audit findings, newly discovered prompt-injection patterns, and spec updates feed directly back into `core/auditor.py` rules—improving detection accuracy and widening the trust moat.
