"""Verify signed attestation records and compile static registry outputs (v2)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.auditor import compute_attestation_sha256


class AttestationIntegrityError(ValueError):
    """Raised when an attestation record fails canonical SHA-256 verification."""


def _write_badge(dist_path: Path, rec: dict[str, Any]) -> None:
    badges_dir = dist_path / "badges"
    badges_dir.mkdir(parents=True, exist_ok=True)
    score = rec["security_score"]
    tier = rec.get("trust_tier", "VERIFIED")
    color = "#4caf50" if score >= 85 else "#ff9800" if score >= 60 else "#f44336"
    if tier == "PLATINUM":
        color = "#2196f3"

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="160" height="20" role="img" aria-label="verispec: {score}/100">
  <linearGradient id="b" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
  <mask id="a"><rect width="160" height="20" rx="3" fill="#fff"/></mask>
  <g mask="url(#a)">
    <path fill="#555" d="M0 0h65v20H0z"/>
    <path fill="{color}" d="M65 0h95v20H65z"/>
    <path fill="url(#b)" d="M0 0h160v20H0z"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="32.5" y="15" fill="#010101" fill-opacity=".3">verispec</text>
    <text x="32.5" y="14">verispec</text>
    <text x="111.5" y="15" fill="#010101" fill-opacity=".3">{tier} {score}</text>
    <text x="111.5" y="14">{tier} {score}</text>
  </g>
</svg>"""
    (badges_dir / f"{rec['id']}.svg").write_text(svg, encoding="utf-8")


def _write_html_dashboard(dist_path: Path, registry_payload: dict[str, Any]) -> None:
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Verispec v2 — Verified Registry & Security Attestations</title>
  <style>
    :root {{
      --bg: #0f172a;
      --card-bg: #1e293b;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --border: #334155;
      --primary: #38bdf8;
      --platinum: #60a5fa;
      --verified: #4ade80;
      --caution: #fbbf24;
      --untrusted: #f87171;
    }}
    body {{
      font-family: system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 2rem;
    }}
    .container {{
      max-width: 1200px;
      margin: 0 auto;
    }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.5rem;
      margin-bottom: 2rem;
    }}
    h1 {{ margin: 0; font-size: 1.8rem; color: var(--primary); }}
    .stats-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 1rem;
      margin-bottom: 2rem;
    }}
    .stat-card {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.25rem;
      text-align: center;
    }}
    .stat-card h3 {{ margin: 0 0 0.5rem 0; font-size: 0.9rem; color: var(--text-muted); }}
    .stat-card .value {{ font-size: 1.8rem; font-weight: bold; }}
    .filters {{
      display: flex;
      gap: 0.75rem;
      margin-bottom: 1.5rem;
      flex-wrap: wrap;
    }}
    .filter-btn {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 0.5rem 1rem;
      border-radius: 6px;
      cursor: pointer;
      font-weight: 500;
    }}
    .filter-btn.active, .filter-btn:hover {{
      background: var(--primary);
      color: var(--bg);
      border-color: var(--primary);
    }}
    .records-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(350px, 1fr));
      gap: 1.5rem;
    }}
    .record-card {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.5rem;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
    }}
    .record-header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      margin-bottom: 1rem;
    }}
    .record-title {{ font-size: 1.2rem; font-weight: 600; margin: 0; }}
    .badge {{
      padding: 0.25rem 0.6rem;
      border-radius: 4px;
      font-size: 0.75rem;
      font-weight: bold;
      text-transform: uppercase;
    }}
    .tier-PLATINUM {{ background: var(--platinum); color: #000; }}
    .tier-VERIFIED {{ background: var(--verified); color: #000; }}
    .tier-CAUTION {{ background: var(--caution); color: #000; }}
    .tier-UNTRUSTED {{ background: var(--untrusted); color: #000; }}
    .meta {{ font-size: 0.85rem; color: var(--text-muted); margin-bottom: 1rem; }}
    .flags {{ display: flex; flex-wrap: wrap; gap: 0.4rem; margin-top: 1rem; }}
    .flag-pill {{ background: rgba(248, 113, 113, 0.15); color: var(--untrusted); padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.75rem; }}
    .footer {{ margin-top: 3rem; text-align: center; color: var(--text-muted); font-size: 0.85rem; border-top: 1px solid var(--border); padding-top: 1rem; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Verispec v2 Security Registry</h1>
        <p style="margin: 0.25rem 0 0 0; color: var(--text-muted);">Deterministic Security Attestation & Spec Compliance for MCP & Agents</p>
      </div>
      <div>
        <a href="api/v1/registry.json" target="_blank" style="color: var(--primary); text-decoration: none; font-weight: 500;">API JSON &rarr;</a>
      </div>
    </header>

    <div class="stats-grid">
      <div class="stat-card">
        <h3>Total Verified Artifacts</h3>
        <div class="value">{registry_payload['summary']['total_records']}</div>
      </div>
      <div class="stat-card">
        <h3>MCP Servers</h3>
        <div class="value">{registry_payload['summary']['mcp_servers']}</div>
      </div>
      <div class="stat-card">
        <h3>Agent Skills</h3>
        <div class="value">{registry_payload['summary']['agent_skills']}</div>
      </div>
      <div class="stat-card">
        <h3>Average Security Score</h3>
        <div class="value">{registry_payload['summary']['average_security_score']}/100</div>
      </div>
    </div>

    <div class="filters">
      <button class="filter-btn active" onclick="filterType('all')">All Artifacts</button>
      <button class="filter-btn" onclick="filterType('mcp-server')">MCP Servers</button>
      <button class="filter-btn" onclick="filterType('agent-skill')">Agent Skills</button>
      <button class="filter-btn" onclick="filterTier('PLATINUM')">Platinum</button>
      <button class="filter-btn" onclick="filterTier('VERIFIED')">Verified</button>
    </div>

    <div class="records-grid" id="recordsGrid">
"""

    for rec in registry_payload["records"]:
        tier = rec.get("trust_tier", "VERIFIED")
        score = rec["security_score"]
        flags_html = "".join([f'<span class="flag-pill">{f}</span>' for f in rec.get("risk_flags", [])])
        if not flags_html:
            flags_html = '<span style="color: var(--verified); font-size: 0.85rem;">No security risk flags</span>'

        html += f"""
      <div class="record-card" data-type="{rec['artifact_type']}" data-tier="{tier}">
        <div>
          <div class="record-header">
            <div>
              <p class="meta" style="margin: 0 0 0.25rem 0; text-transform: uppercase; font-size: 0.7rem;">{rec['artifact_type']}</p>
              <h2 class="record-title">{rec['name']}</h2>
            </div>
            <span class="badge tier-{tier}">{tier} ({score})</span>
          </div>
          <p class="meta">Repo: <a href="{rec['repo_url']}" target="_blank" style="color: var(--primary);">{rec['repo_url']}</a></p>
          <p class="meta">Commit: <code>{rec['commit_sha'][:7]}</code> | Spec: {rec['spec_version']}</p>
          <div class="meta" style="margin-top: 0.5rem;">
            <strong>Findings:</strong> Critical: {rec.get('severity_counts', {}).get('CRITICAL', 0)} | High: {rec.get('severity_counts', {}).get('HIGH', 0)}
          </div>
        </div>
        <div>
          <div class="flags">{flags_html}</div>
          <div style="margin-top: 1rem; display: flex; justify-content: space-between; align-items: center;">
            <a href="registry/records/{rec['id']}.json" target="_blank" style="font-size: 0.85rem; color: var(--primary); text-decoration: none;">View Attestation JSON &rarr;</a>
            <img src="badges/{rec['id']}.svg" alt="badge" style="height: 18px;" />
          </div>
        </div>
      </div>
"""

    html += f"""
    </div>

    <div class="footer">
      Generated at UTC {registry_payload['generated_at_utc']} | Powered by Verispec v2 Zero-Dependency Engine
    </div>
  </div>

  <script>
    function filterType(type) {{
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      event.target.classList.add('active');
      document.querySelectorAll('.record-card').forEach(card => {{
        if (type === 'all' || card.dataset.type === type) {{
          card.style.display = 'flex';
        }} else {{
          card.style.display = 'none';
        }}
      }});
    }}
    function filterTier(tier) {{
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      event.target.classList.add('active');
      document.querySelectorAll('.record-card').forEach(card => {{
        if (card.dataset.tier === tier) {{
          card.style.display = 'flex';
        }} else {{
          card.style.display = 'none';
        }}
      }});
    }}
  </script>
</body>
</html>
"""
    (dist_path / "index.html").write_text(html, encoding="utf-8")


def build_registry(
    records_dir: str | Path = "registry/records",
    dist_dir: str | Path = "dist",
) -> dict[str, Any]:
    """Verify all records in records_dir and emit static registry outputs (v2)."""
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
        _write_badge(dist_path, raw)

    total = len(verified_records)
    avg_score = round(sum(r["security_score"] for r in verified_records) / total, 2) if total else 0.0
    mcp_count = sum(1 for r in verified_records if r["artifact_type"] == "mcp-server")
    skill_count = sum(1 for r in verified_records if r["artifact_type"] == "agent-skill")

    registry_payload: dict[str, Any] = {
        "schema_version": "2.0.0",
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
        "# verispec v2 — Verified MCP Servers & AI Agent Skills",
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
            f"(`{rec['artifact_type']}`, tier: **{rec.get('trust_tier', 'VERIFIED')}**, score: {rec['security_score']}/100)"
        )

    (dist_path / "llms.txt").write_text("\n".join(llms_lines) + "\n", encoding="utf-8")

    _write_html_dashboard(dist_path, registry_payload)
    return registry_payload


def main() -> int:
    payload = build_registry()
    print(f"Verified {payload['summary']['total_records']} records -> dist/api/v1/registry.json & dist/index.html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())