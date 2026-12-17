"""Batch ingestion script for verispec.

Reads registry/targets.json, shallow‑clones each repo into a temporary directory,
runs core/auditor on the cloned target, writes signed attestation records to
registry/records/<id>.json, and appends timestamped snapshots to
registry/history/<id>.jsonl.
"""
from __future__ import annotations
import json
import subprocess
import tempfile
import shutil
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Dict

from core.auditor import audit_target


def _clone_repo(repo_url: str, dest_dir: Path) -> Path:
    """Clone a repo into dest_dir using git depth=1. Returns the path to the repo root."""
    subprocess.run(
        ["git", "clone", "--depth", "1", repo_url, str(dest_dir)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return dest_dir


def _audit_and_store(target_path: Path, record: Dict[str, Any], history_dir: Path) -> None:
    """Write the attestation record and append a timestamped snapshot."""
    # Write the main record
    records_dir = Path("registry") / "records"
    records_dir.mkdir(parents=True, exist_ok=True)
    (records_dir / f"{record['id']}.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )

    # Append snapshot to history file
    history_file = history_dir / f"{record['id']}.jsonl"
    snapshot = {
        "id": record["id"],
        "security_score": record["security_score"],
        "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
    }
    history_file.parent.mkdir(parents=True, exist_ok=True)
    with history_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps(snapshot) + "\n")


def run_ingestion() -> None:
    targets_path = Path("registry") / "targets.json"
    if not targets_path.exists():
        raise FileNotFoundError(f"Targets file not found: {targets_path}")

    targets = json.loads(targets_path.read_text(encoding="utf-8"))
    history_dir = Path("registry") / "history"
    history_dir.mkdir(parents=True, exist_ok=True)

    for entry in targets:
        repo_url = entry["repo_url"]
        commit_sha = entry.get("commit_sha", "HEAD")
        artifact_id = entry["id"]
        name = entry["name"]
        artifact_type = entry["artifact_type"]

        # Create a temporary directory for the clone
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            try:
                clone_root = _clone_repo(repo_url, temp_path)

                # Determine artifact_type if not provided (fallback logic)
                # For simplicity, we keep the provided type; if you want auto‑detect,
                # you could look for mcp.json here.
                # Run auditor
                record = audit_target(
                    str(clone_root),
                    artifact_id=artifact_id,
                    name=name,
                    artifact_type=artifact_type,
                    repo_url=repo_url,
                    commit_sha=commit_sha,
                    spec_version="2026-07-mcp",
                    output_dir="registry/records",
                )

                # Store the record
                _audit_and_store(clone_root, record, history_dir)

            except subprocess.CalledProcessError as e:
                print(f"[ingest] Failed to clone {repo_url}: {e}")
            except Exception as e:
                print(f"[ingest] Error processing {repo_url}: {e}")


if __name__ == "__main__":
    run_ingestion()