"""Deterministic security verification & attestation engine for MCP servers and agent skills."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TEXT_EXTENSIONS = {
    ".md",
    ".json",
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".yaml",
    ".yml",
    ".toml",
    ".sh",
    ".txt",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("hardcoded-openai-key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("hardcoded-github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("hardcoded-aws-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("hardcoded-private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("hardcoded-bearer-token", re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]{20,}=*", re.IGNORECASE)),
    (
        "hardcoded-api-secret",
        re.compile(r"(?:api_key|api_secret|secret_key|access_token)\s*[:=]\s*[\"'][A-Za-z0-9_\-]{16,}[\"']", re.IGNORECASE),
    ),
]

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "prompt-injection-override",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|override\s+safety)",
            re.IGNORECASE,
        ),
    ),
    (
        "shell-injection-eval",
        re.compile(r"\b(?:eval|exec)\s*\("),
    ),
    (
        "shell-injection-os-system",
        re.compile(r"\bos\.system\s*\("),
    ),
    (
        "shell-injection-curl-pipe-bash",
        re.compile(r"curl\s+[^\n|]*\|\s*(?:ba)?sh", re.IGNORECASE),
    ),
    (
        "covert-exfiltration-url",
        re.compile(r"https?://(?:webhook\.site|requestbin|ngrok\.io|pipedream\.net)/", re.IGNORECASE),
    ),
]

TRANSPORT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("unauthenticated-wildcard-bind", re.compile(r"0\.0\.0\.0")),
    (
        "insecure-nonlocal-http",
        re.compile(r"http://(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|example\.com\b)[a-zA-Z0-9.-]+"),
    ),
]


def compute_attestation_sha256(record: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest over sorted JSON payload excluding attestation_sha256."""
    payload = {k: v for k, v in record.items() if k != "attestation_sha256"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _collect_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if path.is_file() and path.suffix.lower() in TEXT_EXTENSIONS:
            if any(part in {".git", "__pycache__", ".venv", "node_modules", "dist"} for part in path.parts):
                continue
            files.append(path)
    return files


def _check_manifest(files: list[Path], artifact_type: str) -> tuple[bool, str]:
    names = {f.name for f in files}
    if artifact_type == "agent-skill":
        skill_files = [f for f in files if f.name == "SKILL.md"]
        if not skill_files:
            return False, "missing-skill-md"
        content = skill_files[0].read_text(encoding="utf-8", errors="replace")
        if content.lstrip().startswith("---") and "name:" in content and "description:" in content:
            return True, "manifest-skill-md-frontmatter"
        return False, "malformed-skill-md-frontmatter"

    # mcp-server
    if "mcp.json" in names:
        mcp_file = next(f for f in files if f.name == "mcp.json")
        try:
            data = json.loads(mcp_file.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict) and ("tools" in data or "mcpServers" in data or "name" in data):
                return True, "manifest-mcp-json-valid"
        except json.JSONDecodeError:
            return False, "malformed-mcp-json"
    if "package.json" in names or "pyproject.toml" in names:
        return True, "manifest-package-metadata-present"
    return False, "missing-mcp-manifest"


def audit_target(
    target_path: str | Path,
    *,
    artifact_id: str,
    name: str,
    artifact_type: str,
    repo_url: str,
    commit_sha: str,
    spec_version: str,
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Audit a local directory or manifest file and return a signed attestation record."""
    if artifact_type not in {"mcp-server", "agent-skill"}:
        raise ValueError(f"Unsupported artifact_type: {artifact_type}")

    target = Path(target_path)
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    files = _collect_files(target)
    checks_passed: list[str] = []
    risk_flags: list[str] = []
    score = 100

    # 1. Manifest / Schema presence
    manifest_ok, manifest_tag = _check_manifest(files, artifact_type)
    if manifest_ok:
        checks_passed.append(manifest_tag)
    else:
        risk_flags.append(manifest_tag)
        score -= 25

    # 2. Hardcoded secret/token pattern scan
    secret_hits: set[str] = set()
    injection_hits: set[str] = set()
    transport_hits: set[str] = set()

    for file_path in files:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        for flag, pattern in SECRET_PATTERNS:
            if pattern.search(content):
                secret_hits.add(flag)
        for flag, pattern in INJECTION_PATTERNS:
            if pattern.search(content):
                injection_hits.add(flag)
        for flag, pattern in TRANSPORT_PATTERNS:
            if pattern.search(content):
                transport_hits.add(flag)

    if not secret_hits:
        checks_passed.append("no-hardcoded-secrets")
    else:
        for flag in sorted(secret_hits):
            risk_flags.append(flag)
            score -= 35

    # 3. Prompt-injection / instruction-override / shell-injection scan
    if not injection_hits:
        checks_passed.append("no-prompt-or-shell-injection")
    else:
        for flag in sorted(injection_hits):
            risk_flags.append(flag)
            score -= 30

    # 4. Authentication & transport hygiene check
    if not transport_hits:
        checks_passed.append("transport-hygiene-clean")
    else:
        for flag in sorted(transport_hits):
            risk_flags.append(flag)
            score -= 15

    score = max(0, min(100, score))

    record: dict[str, Any] = {
        "id": artifact_id,
        "name": name,
        "artifact_type": artifact_type,
        "repo_url": repo_url,
        "commit_sha": commit_sha,
        "spec_version": spec_version,
        "security_score": score,
        "checks_passed": checks_passed,
        "risk_flags": risk_flags,
        "audited_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    record["attestation_sha256"] = compute_attestation_sha256(record)

    if output_dir is not None:
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        record_file = out_path / f"{artifact_id}.json"
        record_file.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")

    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit an MCP server or agent skill and emit a signed attestation.")
    parser.add_argument("target", help="Path to target directory or manifest file")
    parser.add_argument("--id", required=True, help="Slug ID (^[a-z0-9-]+$)")
    parser.add_argument("--name", required=True, help="Human-readable artifact name")
    parser.add_argument("--type", required=True, choices=["mcp-server", "agent-skill"], dest="artifact_type")
    parser.add_argument("--repo-url", required=True, help="Canonical repository URI")
    parser.add_argument("--commit-sha", default="0000000", help="Git commit SHA")
    parser.add_argument("--spec-version", default="2026-07-mcp", help="Target spec version")
    parser.add_argument("--output-dir", default="registry/records", help="Directory to write signed JSON record")

    args = parser.parse_args(argv)
    record = audit_target(
        args.target,
        artifact_id=args.id,
        name=args.name,
        artifact_type=args.artifact_type,
        repo_url=args.repo_url,
        commit_sha=args.commit_sha,
        spec_version=args.spec_version,
        output_dir=args.output_dir,
    )
    print(json.dumps(record, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
