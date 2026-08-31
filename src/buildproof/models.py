"""Strict data contracts shared by the planner, policy, engine, and UI."""

from __future__ import annotations

import json
import math
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Mapping

from .canonical import safe_relative_path, sha256_json


ALLOWED_VERDICTS = {"PASS", "HOLD", "UNKNOWN"}
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
PYTHON_EXECUTABLE_PATTERN = re.compile(
    r"^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$",
    re.IGNORECASE,
)
PORTABLE_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,179}$")
PORTABLE_RELATIVE_PATH_PATTERN = re.compile(r"^[A-Za-z0-9._/-]{1,512}$")
PORTABLE_RECEIPT_PROJECTION_TYPE = "BUILDPROOF_PORTABLE_RECEIPT"
PORTABLE_RECEIPT_PROJECTION_SCHEMA_VERSION = 1
PORTABLE_RECEIPT_PROJECTION_KEYS = {
    "schema_version",
    "projection_type",
    "source_receipt_schema_version",
    "source_receipt_sha256",
    "run_id",
    "fixture_id",
    "fixture_sha256",
    "checklist_sha256",
    "plan_sha256",
    "task_id",
    "task_sha256",
    "idempotency_key",
    "semantic_command",
    "command_sha256",
    "requirement_ids",
    "previous_event_sha256",
    "started_unix_ns",
    "completed_unix_ns",
    "duration_ms",
    "exit_code",
    "timed_out",
    "stdout_sha256",
    "stderr_sha256",
    "artifact_hashes",
    "redaction_count",
    "portable_receipt_sha256",
}


def _require_exact_keys(value: dict[str, Any], expected: set[str], label: str) -> None:
    observed = set(value)
    if observed != expected:
        missing = sorted(expected - observed)
        extra = sorted(observed - expected)
        raise ValueError(f"{label} keys mismatch; missing={missing}, extra={extra}")


def _task_dict(task: "Task | Mapping[str, Any]") -> dict[str, Any]:
    value = task.to_dict() if isinstance(task, Task) else dict(task)
    required = {
        "task_id",
        "requirement_ids",
        "dependency_ids",
        "command",
        "cwd",
        "timeout_seconds",
        "rationale",
    }
    missing = sorted(required - set(value))
    if missing:
        raise ValueError(f"portable receipt task is incomplete; missing={missing}")
    try:
        sha256_json(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("portable receipt task is not canonical JSON") from exc
    return value


def _python_argv_token(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    windows = PureWindowsPath(value)
    posix = PurePosixPath(value)
    if not (windows.is_absolute() or posix.is_absolute()):
        return False
    name = windows.name if windows.name != value else posix.name
    return PYTHON_EXECUTABLE_PATTERN.fullmatch(name) is not None


def _source_argv_matches_command(argv: Any, command: list[Any]) -> bool:
    if not isinstance(argv, list) or len(argv) != len(command):
        return False
    for observed, semantic in zip(argv, command, strict=True):
        if semantic == "{python}":
            if not _python_argv_token(observed):
                return False
        elif observed != semantic:
            return False
    return True


def _portable_command(value: Any) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or value[0] != "{python}"
        or any(not isinstance(item, str) or not item for item in value)
    ):
        raise ValueError("portable receipt command is not a bounded semantic command")
    for item in value[1:]:
        windows = PureWindowsPath(item)
        posix = PurePosixPath(item)
        portable_segments = item.replace("=", "/").split("/")
        if (
            windows.drive
            or windows.root
            or posix.root
            or "\\" in item
            or ":" in item
            or any(ord(character) < 32 for character in item)
            or any(segment in {".", ".."} for segment in portable_segments)
        ):
            raise ValueError("portable receipt command contains an absolute host path")
    return list(value)


def _portable_artifact_hashes(value: Any) -> dict[str, str | None]:
    if not isinstance(value, dict):
        raise ValueError("portable receipt artifact_hashes must be an object")
    projected: dict[str, str | None] = {}
    for raw_path, digest in value.items():
        if not isinstance(raw_path, str):
            raise ValueError("portable receipt artifact path must be a string")
        windows = PureWindowsPath(raw_path)
        posix = PurePosixPath(raw_path)
        if (
            PORTABLE_RELATIVE_PATH_PATTERN.fullmatch(raw_path) is None
            or windows.drive
            or windows.root
            or posix.root
            or "\\" in raw_path
            or any(part in {".", ".."} for part in posix.parts)
        ):
            raise ValueError("portable receipt artifact path has a host-specific shape")
        try:
            safe_relative_path(raw_path)
        except ValueError as exc:
            raise ValueError("portable receipt artifact path is not confined") from exc
        if digest is not None and (
            not isinstance(digest, str) or SHA256_PATTERN.fullmatch(digest) is None
        ):
            raise ValueError("portable receipt artifact hash is invalid")
        projected[raw_path] = digest
    return projected


def verify_portable_receipt_projection(
    value: Mapping[str, Any],
    task: "Task | Mapping[str, Any]",
) -> str:
    """Recompute a path-free receipt projection and its task/idempotency bindings."""

    projection = dict(value)
    _require_exact_keys(
        projection,
        PORTABLE_RECEIPT_PROJECTION_KEYS,
        "portable receipt projection",
    )
    task_value = _task_dict(task)
    command = _portable_command(projection["semantic_command"])
    task_command = _portable_command(task_value.get("command"))
    requirement_ids = projection["requirement_ids"]
    task_requirement_ids = task_value.get("requirement_ids")
    artifact_hashes = _portable_artifact_hashes(projection["artifact_hashes"])
    sha_fields = (
        "source_receipt_sha256",
        "fixture_sha256",
        "checklist_sha256",
        "plan_sha256",
        "task_sha256",
        "idempotency_key",
        "command_sha256",
        "previous_event_sha256",
        "stdout_sha256",
        "stderr_sha256",
        "portable_receipt_sha256",
    )
    if (
        type(projection["schema_version"]) is not int
        or projection["schema_version"] != PORTABLE_RECEIPT_PROJECTION_SCHEMA_VERSION
        or projection["projection_type"] != PORTABLE_RECEIPT_PROJECTION_TYPE
        or type(projection["source_receipt_schema_version"]) is not int
        or projection["source_receipt_schema_version"] != 1
        or any(
            not isinstance(projection[field], str)
            or SHA256_PATTERN.fullmatch(projection[field]) is None
            for field in sha_fields
        )
        or not isinstance(projection["run_id"], str)
        or PORTABLE_IDENTIFIER_PATTERN.fullmatch(projection["run_id"]) is None
        or not isinstance(projection["fixture_id"], str)
        or PORTABLE_IDENTIFIER_PATTERN.fullmatch(projection["fixture_id"]) is None
        or not isinstance(projection["task_id"], str)
        or PORTABLE_IDENTIFIER_PATTERN.fullmatch(projection["task_id"]) is None
        or not isinstance(requirement_ids, list)
        or not requirement_ids
        or any(
            not isinstance(item, str)
            or PORTABLE_IDENTIFIER_PATTERN.fullmatch(item) is None
            for item in requirement_ids
        )
        or not isinstance(task_requirement_ids, list)
        or type(projection["started_unix_ns"]) is not int
        or type(projection["completed_unix_ns"]) is not int
        or projection["started_unix_ns"] < 0
        or projection["started_unix_ns"] > projection["completed_unix_ns"]
        or type(projection["duration_ms"]) not in {int, float}
        or not math.isfinite(projection["duration_ms"])
        or projection["duration_ms"] < 0
        or projection["duration_ms"]
        != round(
            (projection["completed_unix_ns"] - projection["started_unix_ns"])
            / 1_000_000,
            3,
        )
        or type(projection["exit_code"]) is not int
        or type(projection["timed_out"]) is not bool
        or type(projection["redaction_count"]) is not int
        or projection["redaction_count"] < 0
        or artifact_hashes != projection["artifact_hashes"]
        or projection["task_id"] != task_value.get("task_id")
        or command != task_command
        or requirement_ids != task_requirement_ids
        or projection["task_sha256"] != sha256_json(task_value)
        or projection["command_sha256"] != sha256_json(command)
    ):
        raise ValueError("portable receipt projection semantic binding is invalid")
    expected_idempotency_key = sha256_json(
        {
            "run_id": projection["run_id"],
            "task": task_value,
            "fixture_sha256": projection["fixture_sha256"],
            "checklist_sha256": projection["checklist_sha256"],
            "plan_sha256": projection["plan_sha256"],
        }
    )
    if projection["idempotency_key"] != expected_idempotency_key:
        raise ValueError("portable receipt projection idempotency binding is invalid")
    unsigned = {
        key: child
        for key, child in projection.items()
        if key != "portable_receipt_sha256"
    }
    if projection["portable_receipt_sha256"] != sha256_json(unsigned):
        raise ValueError("portable receipt projection hash is invalid")
    return projection["portable_receipt_sha256"]


def project_portable_receipt(
    receipt: Mapping[str, Any],
    task: "Task | Mapping[str, Any]",
) -> dict[str, Any]:
    """Verify a source receipt and emit a canonical projection without host paths."""

    source = dict(receipt)
    source_hash = source.get("receipt_sha256")
    unsigned_source = {
        key: child for key, child in source.items() if key != "receipt_sha256"
    }
    if (
        type(source.get("schema_version")) is not int
        or source.get("schema_version") != 1
        or not isinstance(source_hash, str)
        or SHA256_PATTERN.fullmatch(source_hash) is None
        or sha256_json(unsigned_source) != source_hash
    ):
        raise ValueError("source receipt is not correctly hash-bound")
    task_value = _task_dict(task)
    command = _portable_command(task_value.get("command"))
    requirement_ids = task_value.get("requirement_ids")
    if (
        source.get("task_id") != task_value.get("task_id")
        or source.get("requirement_ids") != requirement_ids
        or source.get("command_sha256") != sha256_json(command)
        or not _source_argv_matches_command(source.get("argv"), command)
    ):
        raise ValueError("source receipt does not match the semantic task command")
    content = {
        "schema_version": PORTABLE_RECEIPT_PROJECTION_SCHEMA_VERSION,
        "projection_type": PORTABLE_RECEIPT_PROJECTION_TYPE,
        "source_receipt_schema_version": source["schema_version"],
        "source_receipt_sha256": source_hash,
        "run_id": source.get("run_id"),
        "fixture_id": source.get("fixture_id"),
        "fixture_sha256": source.get("fixture_sha256"),
        "checklist_sha256": source.get("checklist_sha256"),
        "plan_sha256": source.get("plan_sha256"),
        "task_id": source.get("task_id"),
        "task_sha256": sha256_json(task_value),
        "idempotency_key": source.get("idempotency_key"),
        "semantic_command": command,
        "command_sha256": source.get("command_sha256"),
        "requirement_ids": source.get("requirement_ids"),
        "previous_event_sha256": source.get("previous_event_sha256"),
        "started_unix_ns": source.get("started_unix_ns"),
        "completed_unix_ns": source.get("completed_unix_ns"),
        "duration_ms": source.get("duration_ms"),
        "exit_code": source.get("exit_code"),
        "timed_out": source.get("timed_out"),
        "stdout_sha256": source.get("stdout_sha256"),
        "stderr_sha256": source.get("stderr_sha256"),
        "artifact_hashes": _portable_artifact_hashes(source.get("artifact_hashes")),
        "redaction_count": source.get("redaction_count"),
    }
    projection = {
        **content,
        "portable_receipt_sha256": sha256_json(content),
    }
    verify_portable_receipt_projection(projection, task_value)
    return projection


@dataclass(frozen=True)
class Requirement:
    requirement_id: str
    description: str
    mandatory: bool
    dependencies: tuple[str, ...]
    allowed_commands: tuple[tuple[str, ...], ...]
    expected_exit_code: int
    required_artifacts: tuple[str, ...]
    timeout_seconds: int
    evidence_policy: str

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "Requirement":
        _require_exact_keys(
            value,
            {
                "requirement_id",
                "description",
                "mandatory",
                "dependencies",
                "allowed_commands",
                "expected_exit_code",
                "required_artifacts",
                "timeout_seconds",
                "evidence_policy",
            },
            "requirement",
        )
        requirement = cls(
            requirement_id=str(value["requirement_id"]),
            description=str(value["description"]),
            mandatory=value["mandatory"],
            dependencies=tuple(str(item) for item in value["dependencies"]),
            allowed_commands=tuple(
                tuple(str(argument) for argument in command)
                for command in value["allowed_commands"]
            ),
            expected_exit_code=value["expected_exit_code"],
            required_artifacts=tuple(str(item) for item in value["required_artifacts"]),
            timeout_seconds=value["timeout_seconds"],
            evidence_policy=str(value["evidence_policy"]),
        )
        if not requirement.requirement_id or not requirement.description:
            raise ValueError("requirement ID and description must be non-empty")
        if type(requirement.mandatory) is not bool:
            raise ValueError("mandatory must be a boolean")
        if type(requirement.expected_exit_code) is not int:
            raise ValueError("expected_exit_code must be an integer")
        if type(requirement.timeout_seconds) is not int or not 1 <= requirement.timeout_seconds <= 30:
            raise ValueError("timeout_seconds must be an integer in [1, 30]")
        if not requirement.allowed_commands or any(not command for command in requirement.allowed_commands):
            raise ValueError("every requirement needs at least one non-empty allowed command")
        return requirement

    def to_dict(self) -> dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "description": self.description,
            "mandatory": self.mandatory,
            "dependencies": list(self.dependencies),
            "allowed_commands": [list(command) for command in self.allowed_commands],
            "expected_exit_code": self.expected_exit_code,
            "required_artifacts": list(self.required_artifacts),
            "timeout_seconds": self.timeout_seconds,
            "evidence_policy": self.evidence_policy,
        }


@dataclass(frozen=True)
class Checklist:
    schema_version: int
    fixture_id: str
    requirements: tuple[Requirement, ...]

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "Checklist":
        _require_exact_keys(value, {"schema_version", "fixture_id", "requirements"}, "checklist")
        if value["schema_version"] != 1:
            raise ValueError("unsupported checklist schema_version")
        checklist = cls(
            schema_version=1,
            fixture_id=str(value["fixture_id"]),
            requirements=tuple(Requirement.from_dict(item) for item in value["requirements"]),
        )
        ids = [item.requirement_id for item in checklist.requirements]
        if not checklist.fixture_id or not ids or len(ids) != len(set(ids)):
            raise ValueError("checklist needs a fixture ID and unique requirements")
        known = set(ids)
        for requirement in checklist.requirements:
            unknown = set(requirement.dependencies) - known
            if unknown:
                raise ValueError(f"unknown requirement dependencies: {sorted(unknown)}")
        return checklist

    @classmethod
    def load(cls, path: Path) -> "Checklist":
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("checklist must contain an object")
        return cls.from_dict(value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "fixture_id": self.fixture_id,
            "requirements": [item.to_dict() for item in self.requirements],
        }


@dataclass(frozen=True)
class Task:
    task_id: str
    requirement_ids: tuple[str, ...]
    dependency_ids: tuple[str, ...]
    command: tuple[str, ...]
    cwd: str
    timeout_seconds: int
    rationale: str

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "Task":
        _require_exact_keys(
            value,
            {
                "task_id",
                "requirement_ids",
                "dependency_ids",
                "command",
                "cwd",
                "timeout_seconds",
                "rationale",
            },
            "task",
        )
        return cls(
            task_id=str(value["task_id"]),
            requirement_ids=tuple(str(item) for item in value["requirement_ids"]),
            dependency_ids=tuple(str(item) for item in value["dependency_ids"]),
            command=tuple(str(item) for item in value["command"]),
            cwd=str(value["cwd"]),
            timeout_seconds=value["timeout_seconds"],
            rationale=str(value["rationale"]),
        )

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["requirement_ids"] = list(self.requirement_ids)
        value["dependency_ids"] = list(self.dependency_ids)
        value["command"] = list(self.command)
        return value


@dataclass(frozen=True)
class Plan:
    schema_version: int
    planner_mode: str
    model: str
    framework: str
    tasks: tuple[Task, ...]
    response_sha256: str
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "Plan":
        _require_exact_keys(
            value,
            {
                "schema_version",
                "planner_mode",
                "model",
                "framework",
                "tasks",
                "response_sha256",
                "metadata",
            },
            "plan",
        )
        if value["schema_version"] != 1:
            raise ValueError("unsupported plan schema_version")
        return cls(
            schema_version=1,
            planner_mode=str(value["planner_mode"]),
            model=str(value["model"]),
            framework=str(value["framework"]),
            tasks=tuple(Task.from_dict(item) for item in value["tasks"]),
            response_sha256=str(value["response_sha256"]),
            metadata=dict(value["metadata"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "planner_mode": self.planner_mode,
            "model": self.model,
            "framework": self.framework,
            "tasks": [item.to_dict() for item in self.tasks],
            "response_sha256": self.response_sha256,
            "metadata": self.metadata,
        }


@dataclass(frozen=True)
class RunResult:
    run_id: str
    fixture_id: str
    verdict: str
    requirement_verdicts: tuple[dict[str, Any], ...]
    plan_sha256: str
    ledger_head_before_verdict_sha256: str
    receipt_count: int
    planner_mode: str
    evidence_scope: str

    def __post_init__(self) -> None:
        if self.verdict not in ALLOWED_VERDICTS:
            raise ValueError(f"invalid verdict: {self.verdict}")

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["requirement_verdicts"] = list(self.requirement_verdicts)
        return value
