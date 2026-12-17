verispec repository – Deterministic Security Verification, Spec Compliance Harness & Signed Registry for MCP Servers and AI Agent Skills

Purpose
--------
- Audits MCP servers and agent skills for security compliance, secret leakage, injection risks, and transport hygiene.
- Generates signed attestation records (JSON) and a static machine‑readable registry (dist/api/v1/registry.json) plus a human‑readable summary (dist/llms.txt).
- Zero external runtime dependencies – uses only Python 3.11+ standard library.

Key Components
--------------
1. **core/auditor.py**
   - Collects relevant files (based on extensions) from a target directory or manifest.
   - Checks for:
     * Manifest presence (SKILL.md for agent‑skill, mcp.json for server).
     * Hard‑coded secrets (API keys, tokens, private keys).
     * Injection patterns (prompt‑injection, shell‑injection, OS command injection, exfiltration URLs).
     * Transport hygiene (unauthenticated 0.0.0.0 binds, insecure non‑local HTTP).
   - Produces a security score (0‑100) and lists passed/failed checks.
   - Emits a signed attestation record (includes SHA‑256 hash).

2. **core/build_registry.py**
   - Verifies the canonical SHA‑256 of each attestation record.
   - Aggregates records into a summary (total, MCP servers, agent skills, average security score).
   - Writes:
     * `dist/api/v1/registry.json` – machine‑readable verified index.
     * `dist/llms.txt` – human‑readable index with links to individual records.
   - Additional outputs:
     * `dist/badges/<id>.svg` – shield‑style SVG badge showing `verispec | <score>/100` (green ≥85, amber 60‑84, red <60).
     * `dist/index.html` – dark‑mode, mobile‑responsive single‑page dashboard that fetches `./api/v1/registry.json`, shows KPIs, search, filters, and displays each artifact with its badge, risk flags, score, and links.

3. **examples/**
   - `clean-mcp-server/`: minimal MCP server manifest (`mcp.json`) showing a single `get_status` tool.
   - `clean-agent-skill/`: placeholder for agent skill examples.

4. **tests/**
   - `unittest` suite for verifying the auditor and registry builder.

How to Run an Audit
-------------------
```bash
# Audit a local directory (e.g., an MCP server checkout)
python -m core.auditor examples/clean-mcp-server \
  --id clean-reference-mcp \
  --name "Clean Reference MCP" \
  --type mcp-server \
  --repo-url "https://github.com/cn2-dev/verispec" \
  --commit-sha "abc1234" \
  --spec-version "2026-07-mcp"
```

Building the Registry
---------------------
```bash
python -m core.build_registry
# Outputs:
#   - dist/api/v1/registry.json  (full verified index)
#   - dist/llms.txt              (readable summary)
```

Repository Structure
--------------------
- `vision/` – Thesis, compounding flywheel, IP/engine boundary, and monetization waterfall.
- `schemas/` – Canonical JSON Schema (`attestation-record.schema.json`).
- `core/` – Zero‑dependency Python 3.11+ auditor and registry builder.
- `registry/records/` – Signed, tamper‑evident SHA‑256 attestation records.
- `examples/` – Reference MCP server and agent skill fixtures.
- `tests/` – `unittest` verification suite.

Next Steps (if you want to inspect further)
-----------------------------------------
- Run the auditor on a real MCP server directory to see live security scores.
- Inspect individual attestation records in `registry/records/` to verify signatures and scores.
- Use `dist/api/v1/registry.json` for programmatic access to the verified index.

If you’d like to run an audit on a specific directory or need help interpreting the results, just let me know!