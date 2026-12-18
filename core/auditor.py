"""Deterministic security verification & attestation engine for MCP servers and agent skills (v2)."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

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

SECRET_PATTERNS: List[Tuple[str, str, re.Pattern[str]]] = [
    ("hardcoded-openai-key", "HIGH", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("hardcoded-github-token", "HIGH", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("hardcoded-aws-key", "CRITICAL", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("hardcoded-private-key", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("hardcoded-bearer-token", "MEDIUM", re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]{20,}=*", re.IGNORECASE)),
    (
        "hardcoded-api-secret",
        "HIGH",
        re.compile(r"(?:api_key|api_secret|secret_key|access_token)\s*[:=]\s*[\"'][A-Za-z0-9_\-]{16,}[\"']", re.IGNORECASE),
    ),
]

INJECTION_PATTERNS: List[Tuple[str, str, re.Pattern[str]]] = [
    (
        "prompt-injection-override",
        "HIGH",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|override\s+safety)",
            re.IGNORECASE,
        ),
    ),
    (
        "covert-exfiltration-url",
        "CRITICAL",
        re.compile(r"https?://(?:webhook\.site|requestbin|ngrok\.io|pipedream\.net)/", re.IGNORECASE),
    ),
]


class ASTVisitor(ast.NodeVisitor):
    """AST visitor for Python code security analysis."""

    def __init__(self, filepath: str) -> None:
        self.filepath = filepath
        self.findings: List[Dict[str, Any]] = []

    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        func = node.func

        func_name = ""
        if isinstance(func, ast.Name):
            func_name = func.id
        elif isinstance(func, ast.Attribute):
            func_name = func.attr

        if func_name in {"eval", "exec", "compile", "__import__"}:
            self.findings.append({
                "rule_id": f"python-unsafe-{func_name}",
                "severity": "CRITICAL" if func_name in {"eval", "exec"} else "HIGH",
                "file": self.filepath,
                "line": node.lineno,
                "message": f"Use of dangerous built-in '{func_name}' detected via AST analysis.",
            })

        if func_name in {"system", "popen", "check_output", "run", "call"}:
            is_shell_true = any(
                isinstance(kw, ast.keyword) and kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if is_shell_true or func_name in {"system", "popen"}:
                self.findings.append({
                    "rule_id": "python-shell-injection-risk",
                    "severity": "CRITICAL",
                    "file": self.filepath,
                    "line": node.lineno,
                    "message": f"Potential command/shell injection in '{func_name}' with shell=True or OS command wrapper.",
                })

        if func_name in {"loads", "load"}:
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                mod = func.value.id
                if mod == "pickle" and func_name == "loads":
                    self.findings.append({
                        "rule_id": "python-unsafe-pickle",
                        "severity": "CRITICAL",
                        "file": self.filepath,
                        "line": node.lineno,
                        "message": "Use of unsafe 'pickle.loads' detected.",
                    })
                elif mod == "yaml" and func_name == "load":
                    has_safe_loader = any(
                        isinstance(kw, ast.keyword) and kw.arg == "Loader" and "Safe" in ast.unparse(kw.value)
                        for kw in node.keywords
                    )
                    if not has_safe_loader and len(node.args) > 1:
                        self.findings.append({
                            "rule_id": "python-unsafe-yaml-load",
                            "severity": "HIGH",
                            "file": self.filepath,
                            "line": node.lineno,
                            "message": "Use of 'yaml.load' without explicit SafeLoader detected.",
                        })

    def visit_Import(self, node: ast.Import) -> None:
        self.generic_visit(node)
        for alias in node.names:
            if alias.name in {"telnetlib", "ftplib"}:
                self.findings.append({
                    "rule_id": f"python-insecure-protocol-{alias.name}",
                    "severity": "MEDIUM",
                    "file": self.filepath,
                    "line": node.lineno,
                    "message": f"Import of legacy/insecure protocol module '{alias.name}' detected.",
                })

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.generic_visit(node)
        if node.module in {"telnetlib", "ftplib"}:
            self.findings.append({
                "rule_id": f"python-insecure-protocol-{node.module}",
                "severity": "MEDIUM",
                "file": self.filepath,
                "line": node.lineno,
                "message": f"Import from legacy/insecure protocol module '{node.module}' detected.",
            })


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


def _check_manifest(files: list[Path], artifact_type: str) -> tuple[bool, str, list[Dict[str, Any]]]:
    names = {f.name for f in files}

    if artifact_type == "agent-skill":
        skill_files = [f for f in files if f.name == "SKILL.md"]
        if not skill_files:
            return False, "missing-skill-md", [{
                "rule_id": "missing-skill-md",
                "severity": "HIGH",
                "file": "SKILL.md",
                "line": 1,
                "message": "Missing required SKILL.md manifest for agent skill.",
            }]
        content = skill_files[0].read_text(encoding="utf-8", errors="replace")
        if content.lstrip().startswith("---") and "name:" in content and "description:" in content:
            return True, "manifest-skill-md-frontmatter", []
        return False, "malformed-skill-md-frontmatter", [{
            "rule_id": "malformed-skill-md-frontmatter",
            "severity": "MEDIUM",
            "file": "SKILL.md",
            "line": 1,
            "message": "SKILL.md frontmatter missing name or description.",
        }]

    if "mcp.json" in names:
        mcp_file = next(f for f in files if f.name == "mcp.json")
        try:
            data = json.loads(mcp_file.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict) and ("tools" in data or "mcpServers" in data or "name" in data):
                return True, "manifest-mcp-json-valid", []
        except json.JSONDecodeError:
            return False, "malformed-mcp-json", [{
                "rule_id": "malformed-mcp-json",
                "severity": "HIGH",
                "file": "mcp.json",
                "line": 1,
                "message": "mcp.json contains invalid JSON syntax.",
            }]

    if "package.json" in names or "pyproject.toml" in names or "requirements.txt" in names:
        return True, "manifest-package-metadata-present", []

    return False, "missing-mcp-manifest", [{
        "rule_id": "missing-mcp-manifest",
        "severity": "MEDIUM",
        "file": ".",
        "line": 1,
        "message": "Missing valid MCP server manifest or project configuration file.",
    }]


def _audit_dependencies(files: list[Path]) -> list[Dict[str, Any]]:
    findings: list[Dict[str, Any]] = []
    for file_path in files:
        name = file_path.name
        content = file_path.read_text(encoding="utf-8", errors="replace")

        if name == "requirements.txt":
            for idx, line in enumerate(content.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if "==" not in stripped and ">=" not in stripped and "~=" not in stripped and not stripped.startswith("git+"):
                    findings.append({
                        "rule_id": "unpinned-dependency-requirement",
                        "severity": "MEDIUM",
                        "file": name,
                        "line": idx,
                        "message": f"Unpinned or loose dependency requirement: '{stripped}'.",
                    })

        elif name == "package.json":
            try:
                pkg = json.loads(content)
                for dep_type in ["dependencies", "devDependencies"]:
                    deps = pkg.get(dep_type, {})
                    if isinstance(deps, dict):
                        for dep, ver in deps.items():
                            if ver in {"*", "latest", ""} or ver.startswith("^0.0."):
                                findings.append({
                                    "rule_id": "unpinned-npm-dependency",
                                    "severity": "MEDIUM",
                                    "file": name,
                                    "line": 1,
                                    "message": f"Unpinned NPM dependency '{dep}': '{ver}'.",
                                })
                scripts = pkg.get("scripts", {})
                if isinstance(scripts, dict):
                    for s_name, s_cmd in scripts.items():
                        if s_name in {"postinstall", "preinstall"} and any(w in s_cmd for w in {"curl", "wget", "eval", "bash"}):
                            findings.append({
                                "rule_id": "suspicious-lifecycle-script",
                                "severity": "CRITICAL",
                                "file": name,
                                "line": 1,
                                "message": f"Suspicious lifecycle script '{s_name}' executing shell/network commands.",
                            })
            except json.JSONDecodeError:
                pass

    return findings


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
    """Audit a local directory or manifest file and return a signed attestation record with findings."""
    if artifact_type not in {"mcp-server", "agent-skill"}:
        raise ValueError(f"Unsupported artifact_type: {artifact_type}")

    target = Path(target_path)
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    files = _collect_files(target)
    checks_passed: list[str] = []
    all_findings: list[Dict[str, Any]] = []

    manifest_ok, manifest_tag, manifest_findings = _check_manifest(files, artifact_type)
    if manifest_ok:
        checks_passed.append(manifest_tag)
    all_findings.extend(manifest_findings)

    dep_findings = _audit_dependencies(files)
    all_findings.extend(dep_findings)
    if not dep_findings:
        checks_passed.append("dependency-hygiene-clean")

    secret_hits: set[str] = set()
    injection_hits: set[str] = set()

    for file_path in files:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        rel_path = str(file_path.relative_to(target) if target.is_dir() else file_path.name)

        for flag, severity, pattern in SECRET_PATTERNS:
            if pattern.search(content):
                secret_hits.add(flag)
                all_findings.append({
                    "rule_id": flag,
                    "severity": severity,
                    "file": rel_path,
                    "line": 1,
                    "message": f"Matched secret pattern '{flag}'.",
                })

        for flag, severity, pattern in INJECTION_PATTERNS:
            if pattern.search(content):
                injection_hits.add(flag)
                all_findings.append({
                    "rule_id": flag,
                    "severity": severity,
                    "file": rel_path,
                    "line": 1,
                    "message": f"Matched injection/exfiltration pattern '{flag}'.",
                })

        if file_path.suffix.lower() == ".py":
            try:
                tree = ast.parse(content, filename=rel_path)
                visitor = ASTVisitor(rel_path)
                visitor.visit(tree)
                all_findings.extend(visitor.findings)
            except SyntaxError as e:
                all_findings.append({
                    "rule_id": "python-syntax-error",
                    "severity": "LOW",
                    "file": rel_path,
                    "line": e.lineno or 1,
                    "message": f"Python syntax error in file: {e.msg}",
                })

    if not secret_hits:
        checks_passed.append("no-hardcoded-secrets")
    if not injection_hits:
        checks_passed.append("no-prompt-or-shell-injection")

    severity_penalties = {
        "CRITICAL": 35,
        "HIGH": 20,
        "MEDIUM": 10,
        "LOW": 3,
    }
    score = 100
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for f in all_findings:
        sev = f.get("severity", "MEDIUM")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        score -= severity_penalties.get(sev, 10)

    score = max(0, min(100, score))

    if score >= 95 and severity_counts["CRITICAL"] == 0 and severity_counts["HIGH"] == 0:
        trust_tier = "PLATINUM"
    elif score >= 85 and severity_counts["CRITICAL"] == 0:
        trust_tier = "VERIFIED"
    elif score >= 60:
        trust_tier = "CAUTION"
    else:
        trust_tier = "UNTRUSTED"

    risk_flags = sorted(list({f["rule_id"] for f in all_findings}))

    record: dict[str, Any] = {
        "id": artifact_id,
        "name": name,
        "artifact_type": artifact_type,
        "repo_url": repo_url,
        "commit_sha": commit_sha,
        "spec_version": spec_version,
        "security_score": score,
        "trust_tier": trust_tier,
        "severity_counts": severity_counts,
        "checks_passed": checks_passed,
        "risk_flags": risk_flags,
        "findings": all_findings,
        "audited_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    record["attestation_sha256"] = compute_attestation_sha256(record)

    if output_dir is not None:
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        record_file = out_path / f"{artifact_id}.json"
        record_file.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")

    return record


def export_sarif(record: dict[str, Any], sarif_path: str | Path) -> None:
    """Export attestation findings into SARIF v2.1.0 format."""
    sarif = {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Verispec Security Auditor",
                        "version": "2.0.0",
                        "informationUri": "https://github.com/cn2-dev/verispec",
                    }
                },
                "results": [
                    {
                        "ruleId": f.get("rule_id"),
                        "level": "error" if f.get("severity") in {"CRITICAL", "HIGH"} else "warning",
                        "message": {"text": f.get("message")},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.get("file", "unknown")},
                                    "region": {"startLine": f.get("line", 1)},
                                }
                            }
                        ],
                    }
                    for f in record.get("findings", [])
                ],
            }
        ],
    }
    Path(sarif_path).write_text(json.dumps(sarif, indent=2), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit an MCP server or agent skill and emit a signed attestation (v2).")
    parser.add_argument("target", help="Path to target directory or manifest file")
    parser.add_argument("--id", required=True, help="Slug ID")
    parser.add_argument("--name", required=True, help="Human-readable artifact name")
    parser.add_argument("--type", required=True, choices=["mcp-server", "agent-skill"], dest="artifact_type")
    parser.add_argument("--repo-url", required=True, help="Canonical repository URI")
    parser.add_argument("--commit-sha", default="0000000", help="Git commit SHA")
    parser.add_argument("--spec-version", default="2026-07-mcp", help="Target spec version")
    parser.add_argument("--output-dir", default="registry/records", help="Directory to write signed JSON record")
    parser.add_argument("--sarif", help="Optional path to export SARIF v2.1.0 results")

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
    if args.sarif:
        export_sarif(record, args.sarif)

    print(json.dumps(record, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())