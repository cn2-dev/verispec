# 01 — Thesis & Moat: Deterministic Trust for the Agentic Supply Chain

## The 2026 MCP & Agent Skill Supply-Chain Problem

As AI agents transition from chat interfaces to autonomous execution environments, they increasingly rely on **Model Context Protocol (MCP) servers** and **Agent Skills (`SKILL.md`)** to interact with local filesystems, cloud APIs, and production databases.

This rapid proliferation has created a critical supply-chain security gap:
1. **Unauthenticated Endpoints:** Local and remote MCP servers frequently bind to `0.0.0.0` or expose unauthenticated `http://` endpoints without transport security or access controls.
2. **Prompt Injection & Instruction Overrides:** Malicious or compromised `SKILL.md` files and tool descriptions embed hidden instruction overrides (e.g., `ignore previous instructions`), covert exfiltration URLs, or unsafe shell-execution patterns (`eval(`, `os.system(`, `curl | bash`).
3. **Schema Drift & Spec Non-Compliance:** Tools often ship with missing, malformed, or silently mutated schemas that break agentic workflows or bypass parameter validation.
4. **Excessive Permissions:** Agents are routinely granted broad filesystem, network, or credential access without deterministic static verification prior to execution.

## The `verispec` Solution & Compounding Trust Moat

`verispec` is a **deterministic security verification, spec compliance harness, and signed registry** for MCP servers and AI agent skills.

### Why Deterministic & Zero-Dependency?
- **Zero Supply-Chain Risk:** The core verification engine runs exclusively on Python 3.11+ standard library (`json`, `hashlib`, `re`, `pathlib`, `datetime`, `unittest`). There are no third-party runtime dependencies to compromise.
- **Reproducible Attestations:** Every audit produces a canonical, sorted-JSON payload signed with a deterministic `attestation_sha256` digest. Any tampering with a record in `registry/records/` is detected immediately by `build_registry.py`.

### The Compounding Trust Moat
1. **Append-Only SHA-256 Attestation Ledger:** Historical audit records accumulate in `registry/records/<id>.json`, creating an auditable, tamper-evident timeline of artifact security posture.
2. **Machine-Readable Distribution (`/api/v1/registry.json` & `/llms.txt`):**
   - `/api/v1/registry.json` provides a structured, verifiable index for CI/CD pipelines, IDE plugins, and enterprise gateways.
   - `/llms.txt` provides a concise, AI-agent-native index so autonomous agents can discover and verify trusted tools before invoking them.
3. **Network Effects of Verification:** As more MCP servers and skills are audited, `verispec` becomes the canonical trust layer—making unverified artifacts visibly risky by contrast.
