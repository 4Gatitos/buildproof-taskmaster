"""Fail-closed deterministic validation for model-proposed plans."""

from __future__ import annotations

from collections import defaultdict, deque
from pathlib import Path
import re

from .canonical import safe_relative_path
from .models import Checklist, Plan, Task


class PolicyError(ValueError):
    """The proposed plan violates the frozen execution policy."""


ALLOWED_EXECUTABLE_TOKENS = {"{python}"}
MAX_TASKS = 24
MAX_TOTAL_TIMEOUT_SECONDS = 120
TASK_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def _topological_order(tasks: tuple[Task, ...]) -> tuple[Task, ...]:
    by_id = {task.task_id: task for task in tasks}
    incoming = {task.task_id: len(task.dependency_ids) for task in tasks}
    outgoing: dict[str, list[str]] = defaultdict(list)
    for task in tasks:
        for dependency in task.dependency_ids:
            if dependency not in by_id:
                raise PolicyError(f"task {task.task_id} references unknown dependency {dependency}")
            outgoing[dependency].append(task.task_id)
    ready = deque(sorted(task_id for task_id, count in incoming.items() if count == 0))
    ordered: list[Task] = []
    while ready:
        task_id = ready.popleft()
        ordered.append(by_id[task_id])
        for child in sorted(outgoing[task_id]):
            incoming[child] -= 1
            if incoming[child] == 0:
                ready.append(child)
    if len(ordered) != len(tasks):
        raise PolicyError("task dependency graph contains a cycle")
    return tuple(ordered)


def validate_plan(checklist: Checklist, plan: Plan, fixture_root: Path) -> Plan:
    if not 1 <= len(plan.tasks) <= MAX_TASKS:
        raise PolicyError(f"plan must contain between 1 and {MAX_TASKS} tasks")
    if len({task.task_id for task in plan.tasks}) != len(plan.tasks):
        raise PolicyError("task IDs must be unique")

    requirements = {item.requirement_id: item for item in checklist.requirements}

    for requirement in checklist.requirements:
        if not requirement.mandatory:
            continue
        pending = list(requirement.dependencies)
        dependency_closure: set[str] = set()
        while pending:
            dependency_id = pending.pop()
            if dependency_id in dependency_closure:
                continue
            dependency_closure.add(dependency_id)
            pending.extend(requirements[dependency_id].dependencies)
        optional_dependencies = sorted(
            dependency_id
            for dependency_id in dependency_closure
            if not requirements[dependency_id].mandatory
        )
        if optional_dependencies:
            raise PolicyError(
                f"mandatory requirement {requirement.requirement_id} depends on "
                f"optional requirements {optional_dependencies}"
            )

    task_for_requirement: dict[str, set[str]] = defaultdict(set)
    seen_executions: set[tuple[str, tuple[str, ...]]] = set()
    for task in plan.tasks:
        if not task.task_id or not task.requirement_ids or not task.command:
            raise PolicyError("task ID, requirement coverage, and command are required")
        if TASK_ID_PATTERN.fullmatch(task.task_id) is None:
            raise PolicyError(
                f"task ID must match {TASK_ID_PATTERN.pattern}: {task.task_id!r}"
            )
        if len(set(task.requirement_ids)) != len(task.requirement_ids):
            raise PolicyError(f"task {task.task_id} repeats a requirement ID")
        if len(set(task.dependency_ids)) != len(task.dependency_ids):
            raise PolicyError(f"task {task.task_id} repeats a dependency ID")
        if type(task.timeout_seconds) is not int or not 1 <= task.timeout_seconds <= 30:
            raise PolicyError(f"task {task.task_id} timeout is outside [1, 30]")
        if task.command[0] not in ALLOWED_EXECUTABLE_TOKENS:
            raise PolicyError(f"task {task.task_id} executable is not globally allowed")
        try:
            cwd = safe_relative_path(task.cwd, allow_dot=True)
            resolved = (fixture_root.resolve() / cwd).resolve()
            resolved.relative_to(fixture_root.resolve())
        except ValueError as exc:
            raise PolicyError(f"task {task.task_id} cwd escapes fixture root") from exc
        if cwd != Path("."):
            raise PolicyError(
                f"task {task.task_id} cwd is not allowlisted; owned fixtures execute at '.'"
            )
        if not resolved.is_dir():
            raise PolicyError(f"task {task.task_id} cwd is not an existing directory")
        normalized_command = tuple(task.command)
        execution_key = (str(cwd), normalized_command)
        if execution_key in seen_executions:
            raise PolicyError(
                f"task {task.task_id} repeats an already planned command execution"
            )
        seen_executions.add(execution_key)

        unknown = set(task.requirement_ids) - set(requirements)
        if unknown:
            raise PolicyError(f"task {task.task_id} covers unknown requirements {sorted(unknown)}")
        for requirement_id in task.requirement_ids:
            requirement = requirements[requirement_id]
            if normalized_command not in requirement.allowed_commands:
                raise PolicyError(
                    f"task {task.task_id} command is not allowlisted for {requirement_id}"
                )
            if task.timeout_seconds > requirement.timeout_seconds:
                raise PolicyError(f"task {task.task_id} exceeds requirement timeout")
            task_for_requirement[requirement_id].add(task.task_id)

    total_timeout = sum(task.timeout_seconds for task in plan.tasks)
    if total_timeout > MAX_TOTAL_TIMEOUT_SECONDS:
        raise PolicyError(
            f"plan aggregate timeout {total_timeout}s exceeds "
            f"{MAX_TOTAL_TIMEOUT_SECONDS}s"
        )

    missing = sorted(
        item.requirement_id
        for item in checklist.requirements
        if item.mandatory and not task_for_requirement[item.requirement_id]
    )
    if missing:
        raise PolicyError(f"mandatory requirements are not covered: {missing}")
    repeated_coverage = sorted(
        requirement_id
        for requirement_id, task_ids in task_for_requirement.items()
        if len(task_ids) > 1
    )
    if repeated_coverage:
        raise PolicyError(
            "each covered requirement must map to exactly one task; repeated="
            f"{repeated_coverage}"
        )

    ordered = _topological_order(plan.tasks)
    order_index = {task.task_id: index for index, task in enumerate(ordered)}
    direct_dependencies = {
        task.task_id: set(task.dependency_ids) for task in plan.tasks
    }

    def ancestors(task_id: str) -> set[str]:
        found: set[str] = set()
        pending = list(direct_dependencies[task_id])
        while pending:
            dependency_id = pending.pop()
            if dependency_id in found:
                continue
            found.add(dependency_id)
            pending.extend(direct_dependencies[dependency_id])
        return found

    for requirement in checklist.requirements:
        for dependency in requirement.dependencies:
            dependency_tasks = task_for_requirement[dependency]
            current_tasks = task_for_requirement[requirement.requirement_id]
            if current_tasks and not dependency_tasks:
                raise PolicyError(
                    f"requirement dependency {dependency} is not covered for "
                    f"{requirement.requirement_id}"
                )
            if dependency_tasks and current_tasks:
                if max(order_index[item] for item in dependency_tasks) >= min(
                    order_index[item] for item in current_tasks
                ):
                    raise PolicyError(
                        f"requirement dependency {dependency} is not ordered before "
                        f"{requirement.requirement_id}"
                    )
                for current_task in current_tasks:
                    missing_paths = dependency_tasks - ancestors(current_task)
                    if missing_paths:
                        raise PolicyError(
                            f"requirement dependency {dependency} has no DAG path to "
                            f"task {current_task} for {requirement.requirement_id}"
                        )

    for requirement in checklist.requirements:
        for artifact in requirement.required_artifacts:
            try:
                safe_relative_path(artifact)
            except ValueError as exc:
                raise PolicyError(f"unsafe required artifact path: {artifact!r}") from exc

    return Plan(
        schema_version=plan.schema_version,
        planner_mode=plan.planner_mode,
        model=plan.model,
        framework=plan.framework,
        tasks=tuple(Task.from_dict(task.to_dict()) for task in ordered),
        response_sha256=plan.response_sha256,
        metadata=plan.metadata,
    )
