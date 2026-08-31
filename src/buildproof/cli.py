"""Command-line surface for deterministic evaluation and live Gemini runs."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

from .canonical import sha256_bytes, tree_sha256
from .engine import IntentionalInterruption, WorkflowEngine
from .ledger import SQLiteLedger
from .models import Checklist, Plan
from .planner import DeterministicPlanner, GenAIPlanner
from .policy import validate_plan


def _validate_owned_fixture_source(source: Path) -> None:
    if source.is_symlink() or any(path.is_symlink() for path in source.rglob("*")):
        raise RuntimeError("fixture source must not contain symbolic links")
    if any(path.is_file() and path.suffix.lower() == ".sqlite3" for path in source.rglob("*")):
        raise RuntimeError("fixture source must not contain runtime SQLite state")
    manifest_path = source / "manifest.json"
    if not manifest_path.is_file():
        raise RuntimeError("fixture source lacks its evaluator manifest")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("fixture evaluator manifest is invalid") from exc
    if (
        not isinstance(manifest, dict)
        or manifest.get("fixture_id") != source.name
        or manifest.get("stdlib_only") is not True
        or manifest.get("external_actions") != 0
    ):
        raise RuntimeError("fixture is outside the owned stdlib-only zero-external-action contract")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="buildproof")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run", help="plan, execute, checkpoint, and emit a verdict")
    run.add_argument("--fixture", type=Path, required=True)
    run.add_argument("--run-id", required=True)
    run.add_argument("--state", type=Path, default=Path(".buildproof/state.sqlite3"))
    run.add_argument("--evidence", type=Path, default=Path("evidence"))
    run.add_argument("--workspace-root", type=Path, default=Path(".buildproof/workspaces"))
    run.add_argument("--planner", choices=("offline", "gemini"), default="offline")
    run.add_argument(
        "--model",
        default=os.environ.get("BUILDPROOF_GEMINI_MODEL", "gemini-3.5-flash"),
    )
    run.add_argument("--interrupt-after-task")
    inspect = subparsers.add_parser("inspect", help="verify and print a persisted event chain")
    inspect.add_argument("--state", type=Path, required=True)
    inspect.add_argument("--run-id", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "inspect":
        ledger = SQLiteLedger(args.state)
        try:
            head = ledger.verify_chain(args.run_id)
            print(json.dumps({"head_sha256": head, "events": ledger.events(args.run_id)}, indent=2))
            return 0
        finally:
            ledger.close()

    source_fixture = args.fixture.resolve()
    if not source_fixture.is_dir():
        raise RuntimeError(f"fixture directory does not exist: {source_fixture}")
    _validate_owned_fixture_source(source_fixture)
    workspace_locator = sha256_bytes(args.run_id.encode("utf-8"))[:20]
    fixture = (args.workspace_root / workspace_locator).resolve()
    source_hash = tree_sha256(
        source_fixture,
        extra_ignored={"manifest.json", "artifacts", ".scenario"},
    )
    if fixture.exists():
        workspace_hash = tree_sha256(
            fixture,
            extra_ignored={"artifacts", ".scenario"},
        )
        if workspace_hash != source_hash:
            raise RuntimeError("persisted planner-visible workspace differs from source fixture")
    else:
        fixture.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            source_fixture,
            fixture,
            ignore=shutil.ignore_patterns(
                "manifest.json",
                "artifacts",
                ".scenario",
                "__pycache__",
                "*.pyc",
                "*.sqlite3",
            ),
        )
    checklist = Checklist.load(fixture / "checklist.json")
    planner = (
        DeterministicPlanner()
        if args.planner == "offline"
        else GenAIPlanner(model=args.model)
    )
    ledger = SQLiteLedger(args.state)
    try:
        persisted_events = ledger.events(args.run_id)
        accepted = [
            event for event in persisted_events if event["event_type"] == "PLAN_ACCEPTED"
        ]
        persisted_plan = None
        if persisted_events:
            if len(accepted) != 1 or "plan" not in accepted[0]["payload"]:
                raise RuntimeError("existing run has no single persisted accepted plan")
            persisted_plan = validate_plan(
                checklist,
                Plan.from_dict(accepted[0]["payload"]["plan"]),
                fixture,
            )
        engine = WorkflowEngine(planner=planner, ledger=ledger, evidence_root=args.evidence)
        try:
            result = engine.run(
                run_id=args.run_id,
                fixture_root=fixture,
                checklist=checklist,
                interrupt_after_task=args.interrupt_after_task,
                plan=persisted_plan,
            )
        except IntentionalInterruption as exc:
            print(
                json.dumps(
                    {
                        "run_id": args.run_id,
                        "status": "INTERRUPTED_AFTER_DURABLE_CHECKPOINT",
                        "message": str(exc),
                        "resume_command": "repeat the same command without --interrupt-after-task",
                    },
                    indent=2,
                )
            )
            return 75
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
        return 0 if result.verdict == "PASS" else 3
    finally:
        ledger.close()


if __name__ == "__main__":
    raise SystemExit(main())
