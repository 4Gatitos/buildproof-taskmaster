"""Run the local release checks and emit one machine-readable evidence report.

This script deliberately labels all results as local/offline evidence. It does
not authenticate to Gemini or Google Cloud and cannot establish hackathon stack
eligibility by itself.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from buildproof.engine import IntentionalInterruption, WorkflowEngine
from buildproof.ledger import SQLiteLedger
from buildproof.models import Checklist
from buildproof.planner import DeterministicPlanner


REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = REPO_ROOT / "fixtures"


class ReleaseOutputError(ValueError):
    """The report destination could invalidate or overwrite release evidence."""


def _git_command(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *arguments],
        cwd=REPO_ROOT,
        capture_output=True,
        check=False,
        text=True,
    )


def _git_state() -> dict[str, Any]:
    commit_result = _git_command("rev-parse", "HEAD")
    commit = commit_result.stdout.strip()
    if commit_result.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}", commit):
        commit = "UNCOMMITTED"
    root_result = _git_command("rev-parse", "--show-toplevel")
    observed_root = Path(root_result.stdout.strip()).resolve() if root_result.returncode == 0 else None
    status_result = _git_command("status", "--porcelain", "--untracked-files=all")
    dirty_entries = [line for line in status_result.stdout.splitlines() if line.strip()]
    return {
        "commit": commit,
        "repository_root_matches": observed_root == REPO_ROOT.resolve(),
        "clean": status_result.returncode == 0 and not dirty_entries,
        "dirty_entry_count": len(dirty_entries),
    }


def _validate_output_path(path: Path) -> Path:
    resolved = path.resolve(strict=False)
    if resolved.exists() or resolved.is_symlink():
        raise ReleaseOutputError("refusing to overwrite an existing release report")
    try:
        relative = resolved.relative_to(REPO_ROOT.resolve())
    except ValueError:
        return resolved
    if not relative.parts or relative.parts[0] != "evidence":
        raise ReleaseOutputError(
            "release report inside the repository must be confined to ignored evidence/"
        )
    ignored = _git_command("check-ignore", "-q", "--", relative.as_posix())
    if ignored.returncode != 0:
        raise ReleaseOutputError("release report path inside the repository is not ignored")
    return resolved


def _write_new_report(path: Path, rendered: str) -> None:
    destination = _validate_output_path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        with destination.open("xb") as handle:
            handle.write(rendered.encode("utf-8"))
    except FileExistsError as exc:
        raise ReleaseOutputError("refusing to overwrite an existing release report") from exc


def _copy_planner_visible_fixture(source: Path, destination: Path) -> None:
    if any(path.is_file() and path.suffix.lower() == ".sqlite3" for path in source.rglob("*")):
        raise RuntimeError("fixture source must not contain runtime SQLite state")
    shutil.copytree(
        source,
        destination,
        ignore=shutil.ignore_patterns(
            "manifest.json",
            "artifacts",
            ".scenario",
            "__pycache__",
            "*.pyc",
            "*.sqlite3",
        ),
    )


def _run_fixture(source: Path, root: Path, run_id: str) -> dict[str, Any]:
    manifest = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
    workspace = root / "workspaces" / source.name
    _copy_planner_visible_fixture(source, workspace)
    checklist = Checklist.load(workspace / "checklist.json")
    ledger = SQLiteLedger(root / f"{source.name}.sqlite3")
    try:
        result = WorkflowEngine(
            planner=DeterministicPlanner(),
            ledger=ledger,
            evidence_root=root / "evidence",
        ).run(
            run_id=run_id,
            fixture_root=workspace,
            checklist=checklist,
        )
        final_ledger_head_sha256 = ledger.verify_chain(run_id)
    finally:
        ledger.close()
    return {
        "fixture_id": source.name,
        "expected_verdict": manifest["expected_verdict"],
        "observed_verdict": result.verdict,
        "matched_truth": result.verdict == manifest["expected_verdict"],
        "receipt_count": result.receipt_count,
        "plan_sha256": result.plan_sha256,
        "ledger_head_before_verdict_sha256": (
            result.ledger_head_before_verdict_sha256
        ),
        "final_ledger_head_sha256": final_ledger_head_sha256,
    }


def _measure_resume(root: Path) -> dict[str, Any]:
    source = FIXTURE_ROOT / "F04_stale_readme_command"
    workspace = root / "resume_workspace"
    _copy_planner_visible_fixture(source, workspace)
    checklist = Checklist.load(workspace / "checklist.json")
    state = root / "resume.sqlite3"
    ledger = SQLiteLedger(state)
    planner = DeterministicPlanner()
    plan = planner.plan(checklist, workspace)
    first_task = plan.tasks[0].task_id
    interrupted = False
    try:
        engine = WorkflowEngine(planner=planner, ledger=ledger, evidence_root=root / "resume_evidence")
        try:
            engine.run(
                run_id="release-resume-measurement",
                fixture_root=workspace,
                checklist=checklist,
                interrupt_after_task=first_task,
                plan=plan,
            )
        except IntentionalInterruption:
            interrupted = True
        receipts_after_interruption = ledger.receipts("release-resume-measurement")
        result = engine.run(
            run_id="release-resume-measurement",
            fixture_root=workspace,
            checklist=checklist,
            plan=plan,
        )
        receipts_after_resume = ledger.receipts("release-resume-measurement")
        event_types = [
            event["event_type"] for event in ledger.events("release-resume-measurement")
        ]
        final_ledger_head_sha256 = ledger.verify_chain(
            "release-resume-measurement"
        )
    finally:
        ledger.close()
    return {
        "fixture_id": source.name,
        "failpoint": "AFTER_FIRST_DURABLE_RECEIPT",
        "interruption_observed": interrupted,
        "terminal_receipts_before_resume": len(receipts_after_interruption),
        "terminal_receipts_after_resume": len(receipts_after_resume),
        "completed_task_skips": event_types.count("RESUME_SKIPPED_COMPLETED_TASK"),
        "duplicate_task_receipts": len(receipts_after_resume)
        - len({receipt["task_id"] for receipt in receipts_after_resume}),
        "final_verdict": result.verdict,
        "ledger_head_before_verdict_sha256": (
            result.ledger_head_before_verdict_sha256
        ),
        "final_ledger_head_sha256": final_ledger_head_sha256,
    }


def _run_tests() -> dict[str, Any]:
    environment = os.environ.copy()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "-o", "addopts=", "-q"],
        cwd=REPO_ROOT,
        capture_output=True,
        check=False,
        env=environment,
        text=True,
    )
    combined = f"{completed.stdout}\n{completed.stderr}"
    match = re.search(r"(\d+) passed", combined)
    return {
        "exit_code": completed.returncode,
        "passed": int(match.group(1)) if match else None,
        "success": completed.returncode == 0,
    }


def _is_release_fixture(source: Path) -> bool:
    manifest = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
    return manifest.get("evaluation_role") != "LIVE_GEMINI_ABLATION_HELD_OUT"


def _measure_offline_ablation(root: Path) -> dict[str, Any]:
    source = FIXTURE_ROOT / "F06_held_out_planner_ablation"
    result = _run_fixture(source, root, "offline-fixed-plan-ablation")
    return {
        **result,
        "baseline": "FIRST_DECLARED_COMMAND_FIXED_PLANNER",
        "interpretation": (
            "Expected negative control: a PASS here is a false PASS and demonstrates "
            "why the held-out live Gemini selection gate is material."
        ),
        "live_gemini_result": "PENDING_LIVE_EVIDENCE",
        "eligible_stack_evidence": False,
    }


def build_report() -> dict[str, Any]:
    tests = _run_tests()
    git = _git_state()
    with tempfile.TemporaryDirectory(prefix="buildproof-release-") as temporary:
        root = Path(temporary)
        fixtures = [
            _run_fixture(source, root, f"release-{index:02d}-{source.name.lower()}")
            for index, source in enumerate(sorted(FIXTURE_ROOT.iterdir()), start=1)
            if source.is_dir()
            and (source / "manifest.json").is_file()
            and (source / "checklist.json").is_file()
            and _is_release_fixture(source)
        ]
        resume = _measure_resume(root)
        ablation = _measure_offline_ablation(root)
    invalid = [item for item in fixtures if item["expected_verdict"] != "PASS"]
    false_passes = [item["fixture_id"] for item in invalid if item["observed_verdict"] == "PASS"]
    mismatches = [item["fixture_id"] for item in fixtures if not item["matched_truth"]]
    return {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "git_commit": git["commit"],
        "git": git,
        "evidence_scope": "LOCAL_OFFLINE_ENGINE_ONLY_NOT_GEMINI_OR_GCP_PROOF",
        "external_actions": 0,
        "test_suite": tests,
        "fixture_measurement": {
            "fixture_count": len(fixtures),
            "invalid_fixture_count": len(invalid),
            "false_pass_count": len(false_passes),
            "false_pass_fixture_ids": false_passes,
            "truth_mismatch_count": len(mismatches),
            "truth_mismatch_fixture_ids": mismatches,
            "fixtures": fixtures,
        },
        "interruption_resume_measurement": resume,
        "planner_ablation": ablation,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--require-clean-git",
        action="store_true",
        help="fail unless this is a committed, clean, correctly rooted nested repository",
    )
    arguments = parser.parse_args()
    if arguments.output is not None:
        try:
            _validate_output_path(arguments.output)
        except ReleaseOutputError as exc:
            sys.stderr.write(f"release report rejected: {exc}\n")
            return 2
    report = build_report()
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if arguments.output is not None:
        try:
            _write_new_report(arguments.output, rendered)
        except ReleaseOutputError as exc:
            sys.stderr.write(f"release report rejected: {exc}\n")
            return 2
    sys.stdout.write(rendered)
    checks_passed = (
        report["test_suite"]["success"]
        and report["fixture_measurement"]["false_pass_count"] == 0
        and report["fixture_measurement"]["truth_mismatch_count"] == 0
        and report["interruption_resume_measurement"]["interruption_observed"]
        and report["interruption_resume_measurement"]["duplicate_task_receipts"] == 0
        and (
            not arguments.require_clean_git
            or (
                report["git"]["commit"] != "UNCOMMITTED"
                and report["git"]["repository_root_matches"]
                and report["git"]["clean"]
            )
        )
    )
    return 0 if checks_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
