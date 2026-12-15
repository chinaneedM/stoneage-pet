"""Engine-neutral PET module runtime boundary tests."""
from dataclasses import dataclass
from types import SimpleNamespace
import unittest

from tools.pet_module_runtime import PetModuleRuntime


@dataclass(frozen=True)
class Id:
    value: int


@dataclass(frozen=True)
class Slot:
    value: int


def actor(slot, *, template=113, variant=119, name="pet", level=1, graphic=100297):
    return SimpleNamespace(slot=Slot(slot), template_id=Id(template), variant_id=Id(variant),
        state={"name": name, "free_name": "", "level": level, "graphic_id": graphic})


def session(*, pets=None, default=None):
    return SimpleNamespace(player_state=SimpleNamespace(
        pets=dict(pets or {}), default_pet_slot=None if default is None else Slot(default)))


class FakeApplication:
    def __init__(self):
        self.saved = {}
        self.selection = None
        self.result = None

    def save_game(self, key, state):
        self.saved[key] = state

    def continue_game(self, key):
        return self.saved[key]

    def select_default_pet(self, state, **kwargs):
        self.selection = kwargs
        return self.result


class FakeVisualAssets:
    def __init__(self):
        self.refreshed = []
        self.calls = []
        self.frame = b"fixture-frame"

    def replace_roster(self, player, templates):
        self.refreshed.append((player, templates))

    def roster(self):
        return [{"slot": getattr(slot, "value", slot)} for slot in sorted(self.refreshed[-1][0].pets, key=lambda x: getattr(x, "value", x))]

    def sequence_for_slot(self, **kwargs):
        self.calls.append(kwargs)
        return {**kwargs, "graphic": 100297, "roster": {"slot": kwargs["slot"]}}

    def read_frame(self, plan, index):
        if index != 0:
            raise ValueError("fixture frame index")
        return self.frame


class PetModuleRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.app = FakeApplication()
        self.assets = FakeVisualAssets()
        self.templates = {113: object()}
        self.runtime = PetModuleRuntime(self.app, templates=self.templates,
                                        visual_assets=self.assets)

    def test_snapshot_keeps_duplicate_templates_as_distinct_owned_slots(self):
        state = session(pets={
            Slot(3): actor(3, name="same model A"),
            Slot(1): actor(1, name="same model B", variant=120),
        }, default=3)
        snap = self.runtime.snapshot(state)
        self.assertEqual(snap.pet_count, 2)
        self.assertEqual([p.slot for p in snap.pets], [1, 3])
        self.assertEqual([p.template_id for p in snap.pets], [113, 113])
        self.assertEqual([p.variant_id for p in snap.pets], [120, 119])
        self.assertEqual([p.name for p in snap.pets], ["same model B", "same model A"])
        self.assertEqual([p.is_default for p in snap.pets], [False, True])

    def test_snapshot_rejects_default_or_slot_inconsistency(self):
        with self.assertRaisesRegex(ValueError, "default pet slot"):
            self.runtime.snapshot(session(pets={Slot(1): actor(1)}, default=2))
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.runtime.snapshot(session(pets={Slot(1): actor(2)}))

    def test_save_and_load_refresh_visual_roster_without_persisting_plans(self):
        state = session(pets={Slot(0): actor(0)})
        self.runtime.save("slot-a", state)
        loaded = self.runtime.load("slot-a")
        self.assertIs(loaded, state)
        self.assertEqual(len(self.assets.refreshed), 1)
        self.assertIs(self.assets.refreshed[0][0], state.player_state)
        self.assertIs(self.assets.refreshed[0][1], self.templates)
        self.assertEqual(self.assets.roster(), [{"slot": 0}])

    def test_selector_requires_exact_observation_and_refreshes_only_on_accept(self):
        state = session(pets={Slot(2): actor(2)}, default=2)
        with self.assertRaisesRegex(ValueError, "explicit selector flag"):
            self.runtime.select_default_pet(state, slot=Slot(2), battle_work0=0)
        self.app.result = SimpleNamespace(accepted=False, session=state, reason="battle_active")
        refused = self.runtime.select_default_pet(state, slot=Slot(2), battle_work0=1, flag8=False)
        self.assertFalse(refused.accepted)
        self.assertEqual(self.assets.refreshed, [])
        self.assertIs(self.app.selection["actor"], state.player_state.pets[Slot(2)])
        self.assertIs(self.app.selection["flag8"], False)
        changed = session(pets={Slot(2): actor(2)}, default=None)
        self.app.result = SimpleNamespace(accepted=True, session=changed, reason="selected")
        accepted = self.runtime.select_default_pet(state, slot=Slot(2), battle_work0=0, flag8=False)
        self.assertTrue(accepted.accepted)
        self.assertEqual(len(self.assets.refreshed), 1)
        self.assertIs(self.assets.refreshed[0][0], changed.player_state)

    def test_visual_playback_requires_exact_pc_binding_and_owned_slot(self):
        state = session(pets={Slot(0): actor(0)})
        digest = "a" * 64
        binding = {"source": "tw10", "source_id": "PET-000048",
                   "spr_sha256": digest, "sequence_index": 0}
        plan = self.runtime.visual_sequence(state, slot=0, binding=binding)
        self.assertEqual(self.assets.calls[-1], {"slot": 0, **binding})
        self.assertEqual(self.runtime.read_frame(plan, 0), b"fixture-frame")
        for bad in (
            {**binding, "source": "mobile"},
            {k: v for k, v in binding.items() if k != "spr_sha256"},
            {**binding, "spr_sha256": "not-a-digest"},
            {**binding, "sequence_index": True},
        ):
            with self.assertRaises(ValueError):
                self.runtime.visual_sequence(state, slot=0, binding=bad)
        with self.assertRaisesRegex(ValueError, "not owned"):
            self.runtime.visual_sequence(state, slot=1, binding=binding)

    def test_visual_adapter_is_optional_but_fails_closed_when_requested(self):
        runtime = PetModuleRuntime(self.app, templates=self.templates)
        state = session()
        self.assertEqual(runtime.snapshot(state).pet_count, 0)
        with self.assertRaisesRegex(RuntimeError, "no PC visual"):
            runtime.refresh_visuals(state)
        with self.assertRaisesRegex(RuntimeError, "no PC visual"):
            runtime.visual_sequence(state, slot=0, binding={})


if __name__ == "__main__":
    unittest.main()
