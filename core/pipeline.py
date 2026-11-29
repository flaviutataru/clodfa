"""Clodfa core: early-exit pipeline declaration, validation, cost model and optimizer."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

ANY = "*"


@dataclass
class Stage:
    """One step of a pipeline.

    requires / provides: data the stage needs before running, and data it produces.
    cost: measured load of the stage (any consistent unit: ms, CPU units...).
    exit_rate: probability (0..1) that this stage decides and the request exits here.
    accepts_parents / accepts_children: local link rules. "*" means anything.
    """

    name: str
    requires: set[str] = field(default_factory=set)
    provides: set[str] = field(default_factory=set)
    cost: float = 0.0
    exit_rate: float = 0.0
    accepts_parents: set[str] = field(default_factory=lambda: {ANY})
    accepts_children: set[str] = field(default_factory=lambda: {ANY})

    def __post_init__(self) -> None:
        if not (math.isfinite(self.cost) and math.isfinite(self.exit_rate)):
            raise ValueError(f"{self.name}: cost and exit_rate must be finite numbers")
        if not 0.0 <= self.exit_rate <= 1.0:
            raise ValueError(f"{self.name}: exit_rate must be between 0 and 1")
        if self.cost < 0:
            raise ValueError(f"{self.name}: cost must be >= 0")

    def accepts_parent(self, other: str) -> bool:
        return ANY in self.accepts_parents or other in self.accepts_parents

    def accepts_child(self, other: str) -> bool:
        return ANY in self.accepts_children or other in self.accepts_children


@dataclass
class Link:
    parent: str
    child: str
    ok: bool  # green if both sides agree, red otherwise


@dataclass
class Report:
    valid: bool
    links: list[Link]
    errors: list[str]
    expected_cost: Optional[float]


class Pipeline:
    def __init__(self, stages: Iterable[Stage], inputs: Iterable[str] = ()):
        self.stages: dict[str, Stage] = {}
        for s in stages:
            if s.name in self.stages:
                raise ValueError(f"duplicate stage name: {s.name}")
            self.stages[s.name] = s
        self.inputs: set[str] = set(inputs)

    # ---------- loading ----------

    @classmethod
    def from_dict(cls, data: dict) -> "Pipeline":
        if not isinstance(data, dict):
            raise ValueError("pipeline file must contain a mapping with a 'stages' list")

        def names(raw, field, default):
            v = raw.get(field, default)
            if isinstance(v, str):
                return {v}  # "ip" means one item, not {'i', 'p'}
            if not isinstance(v, (list, tuple, set)) or not all(isinstance(x, str) for x in v):
                raise ValueError(f"{raw.get('name', '?')}: '{field}' must be a list of names")
            return set(v)

        stages = []
        for i, raw in enumerate(data.get("stages") or []):
            if not isinstance(raw, dict) or not isinstance(raw.get("name"), str):
                raise ValueError(f"stage #{i + 1} needs a 'name'")
            stages.append(
                Stage(
                    name=raw["name"],
                    requires=names(raw, "requires", []),
                    provides=names(raw, "provides", []),
                    cost=float(raw.get("cost", 0)),
                    exit_rate=float(raw.get("exit_rate", 0)),
                    accepts_parents=names(raw, "accepts_parents", [ANY]),
                    accepts_children=names(raw, "accepts_children", [ANY]),
                )
            )
        return cls(stages, names(data, "inputs", []))

    @classmethod
    def load(cls, path: str | Path) -> "Pipeline":
        path = Path(path)
        text = path.read_text(encoding="utf-8")
        if path.suffix in (".yaml", ".yml"):
            try:
                import yaml  # type: ignore
            except ImportError as e:  # pragma: no cover
                raise RuntimeError("YAML pipelines need PyYAML: pip install pyyaml") from e
            data = yaml.safe_load(text)
        else:
            data = json.loads(text)
        return cls.from_dict(data)

    # ---------- validation ----------

    def link_ok(self, parent: str, child: str) -> bool:
        return self.stages[parent].accepts_child(child) and self.stages[child].accepts_parent(parent)

    def has_dependency_cycle(self) -> bool:
        """Informational: True if the requires/provides graph has a cycle. Not used for validity —
        with several producers of the same item a cycle in this graph can still allow a valid order;
        the presence check and the optimizer decide validity exactly."""
        producers: dict[str, set[str]] = {}
        for s in self.stages.values():
            for p in s.provides:
                producers.setdefault(p, set()).add(s.name)
        graph = {
            s.name: {prod for r in s.requires - self.inputs for prod in producers.get(r, ()) if prod != s.name}
            for s in self.stages.values()
        }
        WHITE, GREY, BLACK = 0, 1, 2
        color = {n: WHITE for n in graph}

        def visit(n: str) -> bool:
            color[n] = GREY
            for m in graph[n]:
                if color[m] == GREY or (color[m] == WHITE and visit(m)):
                    return True
            color[n] = BLACK
            return False

        return any(color[n] == WHITE and visit(n) for n in graph)

    def check(self, order: list[str]) -> Report:
        errors: list[str] = []
        unknown = [n for n in order if n not in self.stages]
        if unknown:
            return Report(False, [], [f"unknown stage(s): {', '.join(unknown)}"], None)
        if sorted(order) != sorted(self.stages):
            errors.append("order must contain every stage exactly once")

        # Local rule: each consecutive link is green only if both sides agree.
        links = [Link(a, b, self.link_ok(a, b)) for a, b in zip(order, order[1:])]
        for l in links:
            if not l.ok:
                errors.append(f"red link: {l.parent} -> {l.child}")

        # Presence invariant: every requirement is produced upstream (or is a pipeline input).
        available = set(self.inputs)
        for name in order:
            missing = self.stages[name].requires - available
            if missing:
                errors.append(f"{name} requires {sorted(missing)} but nothing upstream provides it")
            available |= self.stages[name].provides

        valid = not errors
        return Report(valid, links, errors, self.expected_cost(order) if valid else None)

    # ---------- cost model ----------

    def expected_cost(self, order: list[str]) -> float:
        """Sum over stages of cost x probability of reaching that stage."""
        total, reach = 0.0, 1.0
        for name in order:
            s = self.stages[name]
            total += s.cost * reach
            reach *= 1.0 - s.exit_rate
        return total

    # ---------- optimizer ----------

    def optimize(self, max_stages: int = 18) -> tuple[Optional[list[str]], Optional[float]]:
        """Exact search for the cheapest valid order.

        Dynamic programming over (set of placed stages, last stage). The probability of reaching
        the next stage depends only on which stages were already placed, so the search is exact.
        Returns (None, None) if no valid order exists.
        """
        names = list(self.stages)
        n = len(names)
        if n == 0:
            return [], 0.0
        if n > max_stages:
            raise ValueError(f"exact optimizer supports up to {max_stages} stages (got {n})")
        idx = {name: i for i, name in enumerate(names)}
        st = [self.stages[nm] for nm in names]
        full = (1 << n) - 1

        reach = [1.0] * (1 << n)
        provided = [set(self.inputs) for _ in range(1 << n)]
        for mask in range(1, 1 << n):
            low = (mask & -mask).bit_length() - 1
            prev = mask & (mask - 1)
            reach[mask] = reach[prev] * (1.0 - st[low].exit_rate)
            provided[mask] = provided[prev] | st[low].provides

        INF = float("inf")
        best: dict[tuple[int, int], float] = {}
        parent: dict[tuple[int, int], Optional[tuple[int, int]]] = {}

        for i, s in enumerate(st):
            if s.requires <= self.inputs:
                best[(1 << i, i)] = s.cost
                parent[(1 << i, i)] = None

        for mask in range(1, 1 << n):
            for last in range(n):
                key = (mask, last)
                if key not in best:
                    continue
                base = best[key]
                for nxt in range(n):
                    if mask & (1 << nxt):
                        continue
                    s = st[nxt]
                    if not s.requires <= provided[mask]:
                        continue
                    if not self.link_ok(names[last], names[nxt]):
                        continue
                    nkey = (mask | (1 << nxt), nxt)
                    val = base + s.cost * reach[mask]
                    if val < best.get(nkey, INF) - 1e-12:
                        best[nkey] = val
                        parent[nkey] = key

        ends = [(best[(full, l)], l) for l in range(n) if (full, l) in best]
        if not ends:
            return None, None
        cost, last = min(ends)
        order: list[str] = []
        key: Optional[tuple[int, int]] = (full, last)
        while key is not None:
            order.append(names[key[1]])
            key = parent[key]
        order.reverse()
        return order, cost
