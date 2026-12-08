"""Recovered25 starter selection for the offline runtime.

Scope: saved setup with blank PET1..4; native fallback and lookup semantics.
The mutable default belongs to a process instance, not a character save.
No full startup or pet creation claim.
"""
from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True)
class StarterGrantPlan:
    slot: int
    enemy_id: int
    master_index: int


@dataclass
class Recovered25StarterSelection:
    _cells: list[int] = field(default_factory=lambda: [0] * 5, init=False, repr=False)

    @property
    def cells(self) -> tuple[int, ...]:
        return tuple(self._cells)

    def getter(self, slot: int) -> int:
        if type(slot) is not int or not 0 <= slot < 5:
            raise ValueError("starter slot outside verified 0..4 domain")
        v = self._cells[slot]
        return v if v > 0 else -1

    def plan(self, elder: int, lookup: Callable[[int], int]) -> tuple[StarterGrantPlan, ...]:
        if type(elder) is not int or not -(1 << 31) <= elder < (1 << 31):
            raise ValueError("elder must be a signed 32-bit character field")
        if self.getter(0) == -1:
            self._cells[0] = {1: 2, 2: 3, 3: 4}.get(elder, 1)
        result = []
        for slot in range(5):
            enemy_id = self.getter(slot)
            # The original getter returns -1, not zero, for empty cells.
            index = lookup(enemy_id)
            if type(index) is not int or not -1 <= index < (1 << 31):
                raise ValueError("master lookup returned an invalid index")
            if enemy_id == -1 and index != -1:
                raise ValueError("invalid enemy ID resolved to a master row")
            result.append(StarterGrantPlan(slot, enemy_id, index))
        return tuple(result)
