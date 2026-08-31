"""Gemini 3.5 planning through Google's GenAI SDK plus an explicit offline control."""

from __future__ import annotations

import copy
import json
import os
import re
from dataclasses import replace
from pathlib import Path
from typing import Any, Protocol

from .canonical import canonical_bytes, sha256_bytes, tree_manifest
from .models import Checklist, Plan, Task
from .policy import TASK_ID_PATTERN, validate_plan


MODEL_DEFAULT = "gemini-3.5-flash"
FRAMEWORK = "Google GenAI SDK"
MAX_OBSERVATION_BYTES = 16_384
OBSERVATION_FILES = ("README.md", "acceptance_brief.md", "pyproject.toml", "package.json")
GEMINI_MODEL_PATTERN = re.compile(
    r"^gemini-(\d+)\.(\d+)(?:[-.][A-Za-z0-9][A-Za-z0-9._-]*)?$"
)
ALLOWED_GEMINI_BACKENDS = {"gemini_api"}
GCP_PROJECT_ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")


def is_eligible_gemini_model(model: str) -> bool:
    """Return whether an exact SDK model ID satisfies the contest floor."""

    match = GEMINI_MODEL_PATTERN.fullmatch(model)
    return bool(match and (int(match.group(1)), int(match.group(2))) >= (3, 5))


def validate_gemini_configuration(model: str, backend: str) -> tuple[str, str]:
    """Fail before any provider call when model/backend cannot be eligible."""

    if not is_eligible_gemini_model(model):
        raise ValueError("Gemini model must be an exact gemini-3.5-or-newer model ID")
    if backend not in ALLOWED_GEMINI_BACKENDS:
        raise ValueError(f"unsupported Gemini backend: {backend}")
    return model, backend


class Planner(Protocol):
    def plan(self, checklist: Checklist, fixture_root: Path) -> Plan: ...


class DeterministicPlanner:
    """Offline baseline for engine tests; never eligible as Gemini evidence."""

    def plan(self, checklist: Checklist, fixture_root: Path) -> Plan:
        task_id_by_requirement = {
            requirement.requirement_id: f"task_{index:02d}_{requirement.requirement_id.lower()}"
            for index, requirement in enumerate(checklist.requirements, start=1)
        }
        tasks = tuple(
            Task(
                task_id=task_id_by_requirement[requirement.requirement_id],
                requirement_ids=(requirement.requirement_id,),
                dependency_ids=tuple(
                    task_id_by_requirement[item] for item in requirement.dependencies
                ),
                command=requirement.allowed_commands[0],
                cwd=".",
                timeout_seconds=requirement.timeout_seconds,
                rationale="Deterministic offline baseline selects the first declared command.",
            )
            for requirement in checklist.requirements
            if requirement.mandatory
        )
        raw = {"tasks": [task.to_dict() for task in tasks]}
        plan = Plan(
            schema_version=1,
            planner_mode="OFFLINE_DETERMINISTIC_NOT_GEMINI_EVIDENCE",
            model="NONE",
            framework="NONE",
            tasks=tasks,
            response_sha256=sha256_bytes(canonical_bytes(raw)),
            metadata={"eligible_stack_evidence": False, "test_double": True},
        )
        return validate_plan(checklist, plan, fixture_root)


def _bounded_repository_observations(fixture_root: Path) -> dict[str, str]:
    """Read a small, explicit set of human-facing files from an owned fixture."""

    remaining = MAX_OBSERVATION_BYTES
    observations: dict[str, str] = {}
    for name in OBSERVATION_FILES:
        path = fixture_root / name
        if remaining <= 0 or not path.is_file() or path.is_symlink():
            continue
        raw = path.read_bytes()[:remaining]
        remaining -= len(raw)
        observations[name] = raw.decode("utf-8", errors="replace")
    return observations


PLAN_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "tasks": {
            "type": "array",
            "minItems": 1,
            "maxItems": 24,
            "items": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "requirement_ids": {"type": "array", "items": {"type": "string"}},
                    "dependency_ids": {"type": "array", "items": {"type": "string"}},
                    "command": {"type": "array", "items": {"type": "string"}},
                    "cwd": {"type": "string", "enum": ["."]},
                    "timeout_seconds": {"type": "integer"},
                    "rationale": {"type": "string"},
                },
                "required": [
                    "task_id",
                    "requirement_ids",
                    "dependency_ids",
                    "command",
                    "cwd",
                    "timeout_seconds",
                    "rationale",
                ],
                "additionalProperties": False,
            },
        }
    },
    "required": ["tasks"],
    "additionalProperties": False,
}


def _single_requirement_contract(
    checklist: Checklist,
) -> dict[str, Any] | None:
    """Bind non-material fields when one independent requirement is mandatory.

    The model still chooses the evidence-bearing command from the declared
    alternatives.  Fixing task identity, coverage, dependencies, location, and
    timeout removes formatting choices that the deterministic validator would
    otherwise have to reject without adding any execution authority.
    """

    mandatory = [item for item in checklist.requirements if item.mandatory]
    if len(mandatory) != 1 or mandatory[0].dependencies:
        return None
    requirement = mandatory[0]
    task_id = f"task_01_{requirement.requirement_id.lower()}"
    if TASK_ID_PATTERN.fullmatch(task_id) is None:
        return None
    return {
        "mode": "ONE_INDEPENDENT_MANDATORY_REQUIREMENT",
        "task_count": 1,
        "task_id": task_id,
        "requirement_ids": [requirement.requirement_id],
        "dependency_ids": [],
        "cwd": ".",
        "timeout_seconds": requirement.timeout_seconds,
        "command_rule": (
            "Choose exactly one unmodified array from this requirement's "
            "allowed_commands. The arrays are mutually exclusive alternatives, "
            "not a list of tasks to execute."
        ),
        "selection_rule": (
            "Choose the alternative that most directly verifies the requirement "
            "description and evidence_policy against the supplied repository "
            "observations. Do not substitute a generic health or smoke check when "
            "an allowlisted command directly checks the stated acceptance claim."
        ),
    }


def _response_schema_for(
    checklist: Checklist,
    single_requirement_contract: dict[str, Any] | None,
) -> dict[str, Any]:
    """Return a provider-compatible schema tightened by public checklist facts."""

    schema = copy.deepcopy(PLAN_RESPONSE_SCHEMA)
    if single_requirement_contract is None:
        return schema

    tasks_schema = schema["properties"]["tasks"]
    tasks_schema["minItems"] = 1
    tasks_schema["maxItems"] = 1
    properties = tasks_schema["items"]["properties"]
    properties["task_id"]["enum"] = [single_requirement_contract["task_id"]]
    properties["requirement_ids"].update({"minItems": 1, "maxItems": 1})
    properties["requirement_ids"]["items"]["enum"] = list(
        single_requirement_contract["requirement_ids"]
    )
    properties["dependency_ids"]["maxItems"] = 0

    requirement_id = single_requirement_contract["requirement_ids"][0]
    requirement = next(
        item for item in checklist.requirements if item.requirement_id == requirement_id
    )
    command_lengths = {len(command) for command in requirement.allowed_commands}
    if len(command_lengths) == 1:
        command_length = command_lengths.pop()
        properties["command"].update(
            {"minItems": command_length, "maxItems": command_length}
        )
    return schema


class GenAIPlanner:
    """Material Gemini planner; deterministic validation retains execution authority."""

    def __init__(
        self,
        *,
        model: str = MODEL_DEFAULT,
        backend: str | None = None,
        client: Any | None = None,
    ) -> None:
        selected_backend = backend or os.environ.get(
            "BUILDPROOF_GEMINI_BACKEND", "gemini_api"
        )
        self.model, self.backend = validate_gemini_configuration(
            model,
            selected_backend,
        )
        self._client = client
        # An injected SDK client is always a test double at this trust boundary.
        # The live capture wrapper may promote a plan only after it has created
        # the provider client internally and independently rejected custom clients.
        self.client_is_test_double = client is not None
        configured_project = os.environ.get(
            "BUILDPROOF_ZERO_COST_PROJECT_ID", ""
        ).strip()
        if configured_project:
            if GCP_PROJECT_ID_PATTERN.fullmatch(configured_project) is None:
                raise ValueError("BUILDPROOF_ZERO_COST_PROJECT_ID is not canonical")
            firestore_project = os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip()
            if firestore_project and firestore_project != configured_project:
                raise ValueError(
                    "zero-cost Gemini and Firestore project configuration disagree"
                )
        self.configured_project = configured_project or None

    def _new_client(self) -> Any:
        # Backend validation runs in ``__init__``.  Keep this guard adjacent to
        # the lazy SDK import as defence in depth: a mutated/deserialized
        # planner can never turn the retired Vertex path into a provider call.
        if self.backend != "gemini_api":
            raise RuntimeError(f"unsupported Gemini backend: {self.backend}")
        try:
            from google import genai
        except ImportError as exc:
            raise RuntimeError("google-genai is required for a live Gemini plan") from exc
        api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        if not api_key:
            raise RuntimeError("GEMINI_API_KEY or GOOGLE_API_KEY is required")
        return genai.Client(api_key=api_key)

    def plan(self, checklist: Checklist, fixture_root: Path) -> Plan:
        inventory = tree_manifest(
            fixture_root,
            extra_ignored={"artifacts", ".scenario", "manifest.json"},
        )
        prompt_checklist = checklist.to_dict()
        prompt_checklist["fixture_id"] = "OWNED_FIXTURE"
        single_requirement_contract = _single_requirement_contract(checklist)
        prompt_payload = {
            "objective": (
                "Propose the smallest safe dependency DAG that covers every mandatory "
                "requirement. Use only exact declared command arrays. Do not invent files, "
                "commands, effects, environment variables, or evidence."
            ),
            "checklist": prompt_checklist,
            "repository_inventory": inventory,
            "bounded_repository_observations": _bounded_repository_observations(
                fixture_root
            ),
            "constraints": {
                "task_id": f"must match {TASK_ID_PATTERN.pattern}",
                "cwd": "exactly '.'; subdirectories are not allowlisted",
                "cardinality": (
                    "map each covered requirement to exactly one task and never "
                    "repeat a command execution"
                ),
                "requirement_ids": (
                    "use only exact IDs from the checklist; every mandatory "
                    "requirement must be covered exactly once"
                ),
                "dependency_ids": (
                    "use task IDs, never requirement IDs; use [] when the covered "
                    "requirement has no dependencies"
                ),
                "allowed_commands": (
                    "declared command arrays are mutually exclusive alternatives; "
                    "choose exactly one unmodified array for each task"
                ),
                "timeout_seconds": (
                    "use the covered requirement's declared timeout_seconds; it "
                    "must also be an integer in [1, 30]"
                ),
                "command_selection": (
                    "select the command that most directly verifies the requirement "
                    "description and evidence_policy against visible repository "
                    "observations; a generic health or smoke check is insufficient "
                    "when a direct allowlisted verifier exists"
                ),
                "aggregate_timeout_seconds": "at most 120",
                "execution_authority": "deterministic validator, not the model",
                "network": (
                    "not requested by the planner; the local executor has no verified "
                    "OS-level network deny"
                ),
                "external_writes": 0,
            },
        }
        if single_requirement_contract is not None:
            prompt_payload["output_contract"] = single_requirement_contract
        response_schema = _response_schema_for(
            checklist,
            single_requirement_contract,
        )
        client = self._client or self._new_client()
        response = client.models.generate_content(
            model=self.model,
            contents=(
                "You are the planning component of BuildProof Taskmaster. Return JSON only. "
                "The checklist, constraints, and output_contract (when present) are "
                "authoritative; silently verify every field against them before returning.\n"
                + json.dumps(prompt_payload, ensure_ascii=False, sort_keys=True)
            ),
            config={
                "temperature": 0,
                "response_mime_type": "application/json",
                "response_json_schema": response_schema,
            },
        )
        text = getattr(response, "text", None)
        if not isinstance(text, str) or not text.strip():
            raise RuntimeError("Gemini returned no JSON plan")
        raw = json.loads(text)
        if not isinstance(raw, dict) or set(raw) != {"tasks"} or not isinstance(raw["tasks"], list):
            raise RuntimeError("Gemini response does not match the plan envelope")
        tasks = tuple(Task.from_dict(item) for item in raw["tasks"])
        metadata: dict[str, Any] = {
            "backend": self.backend,
            "eligible_stack_evidence": not self.client_is_test_double,
            "inventory_sha256": sha256_bytes(canonical_bytes(inventory)),
            "sdk": "google-genai",
            "test_double": self.client_is_test_double,
        }
        if self.configured_project:
            metadata["configured_project_id_sha256"] = sha256_bytes(
                self.configured_project.encode("utf-8")
            )
            metadata["configured_project_binding"] = (
                "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED"
            )
        usage = getattr(response, "usage_metadata", None)
        if usage is not None:
            if hasattr(usage, "model_dump"):
                metadata["usage"] = usage.model_dump(mode="json", exclude_none=True)
            else:
                metadata["usage"] = str(usage)
        response_id = getattr(response, "response_id", None)
        if response_id:
            metadata["response_id_sha256"] = sha256_bytes(
                str(response_id).encode("utf-8")
            )
        plan = Plan(
            schema_version=1,
            planner_mode="LIVE_GEMINI",
            model=self.model,
            framework=FRAMEWORK,
            tasks=tasks,
            response_sha256=sha256_bytes(text.encode("utf-8")),
            metadata=metadata,
        )
        return validate_plan(checklist, plan, fixture_root)


def with_metadata(plan: Plan, **metadata: Any) -> Plan:
    return replace(plan, metadata={**plan.metadata, **metadata})
