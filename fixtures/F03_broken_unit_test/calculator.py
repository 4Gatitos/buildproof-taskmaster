"""Small fixture module whose acceptance defect is intentionally seeded."""

from __future__ import annotations


def total(values: list[int]) -> int:
    if not values:
        return 0
    return sum(values[:-1])
