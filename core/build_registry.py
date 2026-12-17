"""Verify signed attestation records and compile static registry outputs."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.auditor import compute_attestation_sha256


class AttestationIntegrityError(ValueError):
    """Raised when an attestation record fails canonical SHA-256 verification."""


def build_registry(
    records_dir: str | Path = "registry/records",
    dist_dir: str | Path = "dist",
) -> dict[str, Any]:
    """Verify all records in records_dir and emit dist/api/v1/registry.json and dist/llms.txt."""
    records_path = Path(records_dir)
    dist_path = Path(dist_dir)

    if not records_path.exists():
        raise FileNotFoundError(f"Records directory not found: {records_path}")

    verified_records: list[dict[str, Any]] = []
    for record_file in sorted(records_path.glob("*.json")):
        raw = json.loads(record_file.read_text(encoding="utf-8"))
        expected_sha = raw.get("attestation_sha256")
        actual_sha = compute_attestation_sha256(raw)
        if expected_sha != actual_sha:
            raise AttestationIntegrityError(
                f"Tampered or invalid attestation_sha256 in {record_file}: "
                f"expected {expected_sha}, computed {actual_sha}"
            )
        verified_records.append(raw)

    total = len(verified_records)
    avg_score = round(sum(r["security_score"] for r in verified_records) / total, 2) if total else 0.0
    mcp_count = sum(1 for r in verified_records if r["artifact_type"] == "mcp-server")
    skill_count = sum(1 for r in verified_records if r["artifact_type"] == "agent-skill")

    registry_payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "total_records": total,
            "mcp_servers": mcp_count,
            "agent_skills": skill_count,
            "average_security_score": avg_score,
        },
        "records": verified_records,
    }

    api_dir = dist_path / "api" / "v1"
    api_dir.mkdir(parents=True, exist_ok=True)
    (api_dir / "registry.json").write_text(json.dumps(registry_payload, indent=2) + "\n", encoding="utf-8")

    llms_lines = [
        "# verispec — Verified MCP Servers & AI Agent Skills",
        "",
        f"> Deterministic SHA-256 attested registry ({total} verified artifacts, avg score: {avg_score}/100)",
        "",
        "## Endpoints",
        "- Full JSON Registry: `/api/v1/registry.json`",
        "",
        "## Verified Artifacts",
    ]
    for rec in verified_records:
        llms_lines.append(
            f"- [{rec['name']}](registry/records/{rec['id']}.json) "
            f"(`{rec['artifact_type']}`, score: {rec['security_score']}/100, sha256: `{rec['attestation_sha256'][:12]}...`)"
        )

    (dist_path / "llms.txt").write_text("\n".join(llms_lines) + "\n", encoding="utf-8")

    # Generate static HTML index
    rows = "\n".join(
        f"<tr><td>{rec['name']}</td><td>{rec['artifact_type']}</td>"
        f"<td>{rec['security_score']}/100</td><td><code>{rec['attestation_sha256'][:12]}...</code></td></tr>"
        for rec in verified_records
    )
    index_html = (
        "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\">"
        "<title>verispec Registry</title></head>\n<body>\n"
        f"<h1>verispec Verified Registry ({total} artifacts, avg {avg_score}/100)</h1>\n"
        "<table><thead><tr><th>Name</th><th>Type</th><th>Score</th><th>SHA-256</th></tr></thead>\n"
        f"<tbody>\n{rows}\n</tbody></table>\n</body>\n</html>\n"
    )
    (dist_path / "index.html").write_text(index_html, encoding="utf-8")

    # Generate SVG badges
    badges_dir = dist_path / "badges"
    badges_dir.mkdir(parents=True, exist_ok=True)
    for rec in verified_records:
        score = rec["security_score"]
        color = "#2ea44f" if score >= 80 else ("#d29922" if score >= 50 else "#cf222e")
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="140" height="20" role="img" '
            f'aria-label="verispec: {score}/100">'
            f'<rect width="80" height="20" fill="#555"/>'
            f'<rect x="80" width="60" height="20" fill="{color}"/>'
            f'<text x="40" y="14" fill="#fff" font-family="sans-serif" font-size="11" text-anchor="middle">verispec</text>'
            f'<text x="110" y="14" fill="#fff" font-family="sans-serif" font-size="11" text-anchor="middle">{score}/100</text>'
            f'</svg>\n'
        )
        (badges_dir / f"{rec['id']}.svg").write_text(svg, encoding="utf-8")

    return registry_payload


def main() -> int:
    payload = build_registry()
    print(f"Verified {payload['summary']['total_records']} records -> dist/api/v1/registry.json & dist/llms.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
