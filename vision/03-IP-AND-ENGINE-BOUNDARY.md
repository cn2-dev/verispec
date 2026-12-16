# 03 — IP & Engine Boundary

To maintain clean legal, operational, and capital discipline, `verispec` enforces a strict boundary between **Engine A** and **Engine B**.

## Engine A: `CN2.Dev` (Active Cash-Flow Products & Services)
- **Focus:** Client services, consulting, custom integrations, and active cash-flow products.
- **Capital Profile:** Generates immediate operating revenue and funds Buckets 1–5.
- **Ownership:** Engine A may *consume* `verispec` public registry outputs (`/api/v1/registry.json`, `/llms.txt`) or integrate `verispec` checks into client deliverables, but Engine A does not own or encumber `verispec`'s core IP.

## Engine B: `verispec` (Compounding Infrastructure IP & Audit Datasets)
- **Focus:** Deterministic security verification engine (`core/`), canonical schemas (`schemas/`), historical SHA-256 attestation ledger (`registry/records/`), and public machine-readable indexes (`dist/`).
- **Capital Profile:** `$0.00` upfront infrastructure cost, `$0.00` live capital. Runs on local Python 3.11+ stdlib and free GitHub Actions + static hosting.
- **Ownership:** All core verification logic, schemas, and historical audit datasets remain strictly isolated inside the `verispec` repository.

## Boundary Rules
1. **No Cross-Contamination:** `verispec` must never depend on Engine A's proprietary client code, paid APIs, or private databases.
2. **Clean Licensing:** `verispec` core is MIT-licensed open infrastructure, ensuring maximum adoption and zero friction for ecosystem contributors.
3. **Composable Consumption:** Engine A (and any third party) interacts with `verispec` strictly through its public CLI, Python module interface, or static JSON/`llms.txt` endpoints.
