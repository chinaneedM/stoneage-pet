"""Engine-neutral PET module service boundary.

The desktop/web layer talks to this API; it does not mutate domain state or
choose visual carriers. Gameplay authority remains in PetApplicationFacade
and the shared local runtime. Visual plans are explicit, read-only bindings.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import re
from typing import Any, Protocol


PC_RUNTIME_VISUAL_SOURCES = frozenset({"tw10", "tw85_grid", "hf74"})
_VISUAL_BINDING_KEYS = frozenset({"source", "source_id", "spr_sha256", "sequence_index"})
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class PetApplicationPort(Protocol):
    def save_game(self, save_key: str, session: object) -> None: ...
    def continue_game(self, save_key: str) -> object: ...
    def select_default_pet(self, session: object, *, slot: object | None,
                           battle_work0: int, actor: object | None = None,
                           flag8: bool | None = None) -> object: ...


class PetVisualAssetsPort(Protocol):
    def replace_roster(self, player: object, templates: Mapping) -> None: ...
    def roster(self) -> list[dict[str, Any]]: ...
    def sequence_for_slot(self, *, slot: int, source: str, source_id: str,
                          spr_sha256: str, sequence_index: int) -> dict[str, Any]: ...
    def read_frame(self, plan: Mapping[str, Any], index: int) -> bytes: ...


@dataclass(frozen=True)
class PetRosterEntry:
    """One owned slot; duplicate templates remain separate owned instances."""
    slot: int
    template_id: int | str
    variant_id: int | str
    name: str
    level: int | None
    graphic_id: int | None
    is_default: bool


@dataclass(frozen=True)
class PetModuleSnapshot:
    pets: tuple[PetRosterEntry, ...]
    default_slot: int | None

    @property
    def pet_count(self) -> int:
        return len(self.pets)


def _domain_id(value: object, label: str) -> int | str:
    result = getattr(value, "value", None)
    if type(result) not in (int, str) or (type(result) is str and not result.strip()):
        raise ValueError(f"invalid {label}")
    if type(result) is int and result < 0:
        raise ValueError(f"invalid {label}")
    return result


def _slot_number(value: object, label: str) -> int:
    result = getattr(value, "value", None)
    if type(result) is not int or result < 0:
        raise ValueError(f"invalid {label}")
    return result


def _optional_nonnegative_int(value: object, label: str) -> int | None:
    if value is None:
        return None
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid {label}")
    return value


class PetModuleRuntime:
    """Stable use-case API for future desktop and browser presentation adapters.

    This class deliberately contains no Tk, browser, filesystem path, archive
    reader or historical rule implementation. Those are injected adapters.
    """

    def __init__(self, application: PetApplicationPort, *,
                 templates: Mapping, visual_assets: PetVisualAssetsPort | None = None):
        if application is None or not isinstance(templates, Mapping):
            raise TypeError("application port and versioned template mapping required")
        self.application = application
        self.templates = templates
        self.visual_assets = visual_assets

    @staticmethod
    def snapshot(session: object) -> PetModuleSnapshot:
        player = getattr(session, "player_state", None)
        if player is None:
            player = getattr(session, "player", None)
        if player is None:
            raise TypeError("runtime session has no player state")
        pets = getattr(player, "pets", None)
        if not isinstance(pets, Mapping):
            raise TypeError("player pet roster must be a mapping")
        default = getattr(player, "default_pet_slot", None)
        default_slot = None if default is None else _slot_number(default, "default pet slot")
        rows = []
        for key, actor in pets.items():
            slot = _slot_number(key, "pet roster key")
            actor_slot = _slot_number(getattr(actor, "slot", None), "pet actor slot")
            if slot != actor_slot:
                raise ValueError("pet actor slot does not match roster key")
            state = getattr(actor, "state", None)
            if not isinstance(state, Mapping):
                raise TypeError("pet actor state must be a mapping")
            free_name = state.get("free_name")
            base_name = state.get("name")
            name = free_name if isinstance(free_name, str) and free_name else base_name
            if name is None:
                name = ""
            if not isinstance(name, str):
                raise ValueError("invalid pet display name")
            rows.append(PetRosterEntry(
                slot=slot,
                template_id=_domain_id(getattr(actor, "template_id", None), "pet template id"),
                variant_id=_domain_id(getattr(actor, "variant_id", None), "pet variant id"),
                name=name,
                level=_optional_nonnegative_int(state.get("level"), "pet level"),
                graphic_id=_optional_nonnegative_int(state.get("graphic_id"), "pet graphic id"),
                is_default=(slot == default_slot),
            ))
        rows.sort(key=lambda row: row.slot)
        if default_slot is not None and default_slot not in {row.slot for row in rows}:
            raise ValueError("default pet slot is not owned")
        return PetModuleSnapshot(tuple(rows), default_slot)

    def save(self, save_key: str, session: object) -> None:
        if not isinstance(save_key, str) or not save_key.strip():
            raise ValueError("save key must be non-empty")
        self.application.save_game(save_key, session)

    def load(self, save_key: str) -> object:
        if not isinstance(save_key, str) or not save_key.strip():
            raise ValueError("save key must be non-empty")
        session = self.application.continue_game(save_key)
        if self.visual_assets is not None:
            self.refresh_visuals(session)
        return session

    def select_default_pet(self, session: object, *, slot: object | None,
                           battle_work0: int, flag8: bool | None = None) -> object:
        player = getattr(session, "player_state", None)
        if player is None:
            player = getattr(session, "player", None)
        if player is None or not isinstance(getattr(player, "pets", None), Mapping):
            raise TypeError("runtime session has no pet roster")
        actor = None if slot is None else player.pets.get(slot)
        if actor is not None and type(flag8) is not bool:
            raise ValueError("explicit selector flag observation required for an owned pet")
        if actor is None and flag8 is not None:
            raise ValueError("selector flag observation cannot be supplied for an absent pet")
        result = self.application.select_default_pet(
            session, slot=slot, battle_work0=battle_work0, actor=actor, flag8=flag8)
        if getattr(result, "accepted", False) and self.visual_assets is not None:
            self.refresh_visuals(result.session)
        return result

    def refresh_visuals(self, session: object) -> tuple[dict[str, Any], ...]:
        if self.visual_assets is None:
            raise RuntimeError("no PC visual asset adapter configured")
        player = getattr(session, "player_state", None)
        if player is None:
            player = getattr(session, "player", None)
        if player is None:
            raise TypeError("runtime session has no player state")
        self.visual_assets.replace_roster(player, self.templates)
        return tuple(dict(row) for row in self.visual_assets.roster())

    def visual_sequence(self, session: object, *, slot: int,
                        binding: Mapping[str, Any]) -> dict[str, Any]:
        if self.visual_assets is None:
            raise RuntimeError("no PC visual asset adapter configured")
        if type(slot) is not int or slot < 0:
            raise ValueError("invalid owned pet slot")
        if not isinstance(binding, Mapping) or set(binding) != _VISUAL_BINDING_KEYS:
            raise ValueError("complete explicit visual binding required")
        source = binding["source"]
        source_id = binding["source_id"]
        digest = binding["spr_sha256"]
        sequence_index = binding["sequence_index"]
        if source not in PC_RUNTIME_VISUAL_SOURCES:
            raise ValueError("unadmitted PC visual source")
        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError("explicit source id required")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise ValueError("exact SPR SHA-256 required")
        if type(sequence_index) is not int or sequence_index < 0:
            raise ValueError("invalid explicit sequence index")
        if slot not in {row.slot for row in self.snapshot(session).pets}:
            raise ValueError("visual slot is not owned")
        plan = self.visual_assets.sequence_for_slot(
            slot=slot, source=source, source_id=source_id,
            spr_sha256=digest, sequence_index=sequence_index)
        roster = plan.get("roster")
        if (not isinstance(roster, Mapping) or roster.get("slot") != slot
                or plan.get("source") != source or plan.get("source_id") != source_id
                or plan.get("spr_sha256") != digest
                or plan.get("sequence_index") != sequence_index):
            raise ValueError("visual provider returned a mismatched source binding")
        return plan

    def read_frame(self, plan: Mapping[str, Any], index: int) -> bytes:
        if self.visual_assets is None:
            raise RuntimeError("no PC visual asset adapter configured")
        if not isinstance(plan, Mapping) or type(index) is not int or index < 0:
            raise ValueError("invalid frame request")
        raw = self.visual_assets.read_frame(plan, index)
        if not isinstance(raw, bytes) or not raw:
            raise ValueError("visual provider returned an empty or non-byte frame")
        return raw
