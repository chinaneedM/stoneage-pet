"""Exercise base projection using actual shared models and synthetic tables.

Native receipt checks remain independent from these synthetic table tests.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from test_pet_recovered25_rebirth_shared_session import (
    OWNER, fixtures, setup, apply, snapshot, META, EVENT_71,
)
from tools.pet_recovered25_rebirth_base_projection import apply_rebirth_with_base_projection
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_local_runtime_save import encode_local_runtime_save, decode_local_runtime_save
from tools.stoneage_recovered25_enemybase_runtime import Recovered25EnemybaseRuntime
from tools.stoneage_recovered25_exp_runtime import Recovered25ExpRuntime
from tools.stoneage_singleplayer_domain import PetSlot
from tools.stoneage_tw10_25_bridge_model import PetTemplateBridge

def enemybase(initnum=20):
    return Recovered25EnemybaseRuntime({100: PetTemplateBridge(
        tempno=100, graphic_id=0, name=None, ai=0, earth=0, water=0,
        fire=0, wind=0, skill_slots=5, skill_ids=(), init_num=initnum)})


def run(session, f, **overrides):
    kwargs = dict(owner=OWNER, enemybase_runtime=enemybase(),
        exp_runtime=Recovered25ExpRuntime((0, 123, 456), "synthetic-fixture"),
        offsets=(-2, 2, -1, 1), destinations=(0, 1, 2, 3, 0, 1, 2, 3, 0, 1),
        pre_equipment_only=True, reject_delete_slot=f["delete_failure"],
        reject_creation_index=f["creation_failure"])
    return apply_rebirth_with_base_projection(session, **(kwargs | overrides))


class TestRebirthBaseProjection(unittest.TestCase):
    def test_success_uses_new_internal_stats_and_level_one_exp(self):
        for f in fixtures()[:3]:
            with self.subTest(fixture=f["name"]), TemporaryDirectory() as tmp:
                before = setup(f)
                after, result, trace = run(before, f)
                self.assertEqual(result, 1)
                # Old callback values were 321 HP/42 attack/43 def/44 quick.
                # The new path derives the four base stats from actual
                # internally written creation values, not old fixture stats.
                pet = after.player_state.pets[PetSlot(0)]
                self.assertEqual((pet.growth.internal_vital, pet.growth.internal_strength,
                                  pet.growth.internal_toughness, pet.growth.internal_dexterity),
                                 (400, 520, 740, 780))
                self.assertEqual({k: pet.state[k] for k in
                    ("hp","max_hp","attack","defense","quick","level","exp","max_exp")},
                    {"hp":36,"max_hp":36,"attack":6,"defense":8,"quick":7,
                     "level":1,"exp":0,"max_exp":123})
                self.assertEqual(pet.state[META]["count"], f["prior"]+1)
                self.assertIn(EVENT_71, after.world_flags)
                self.assertEqual(trace, apply(before, f)[2])
                store = LocalFilesystemPersistenceStore(Path(tmp))
                payload = encode_local_runtime_save(snapshot(after))
                store.save("rebirth", payload)
                restored = decode_local_runtime_save(store.load("rebirth"),
                    expected_contract_id="fixture-contract", expected_world_profile="recovered25")
                self.assertEqual(encode_local_runtime_save(restored), payload)

    def test_failure_keeps_deletions_and_no_projection(self):
        for f in fixtures():
            if f["name"] not in ("creation_rejected_after_delete", "later_same_id_delete_failure"):
                continue
            before = setup(f)
            after, result, trace = run(before, f)
            expected, old_result, old_trace = apply(before, f)
            self.assertEqual((result, trace), (old_result, old_trace))
            self.assertEqual(encode_local_runtime_save(snapshot(after)),
                             encode_local_runtime_save(snapshot(expected)))
            self.assertNotIn(EVENT_71, after.world_flags)

    def test_reject_missing_configuration_and_full_compliance(self):
        f = fixtures()[0]
        s = setup(f)
        with self.assertRaisesRegex(ValueError, "pre-equipment"):
            run(s, f, pre_equipment_only=False)
        with self.assertRaisesRegex(ValueError, "INITNUM"):
            run(s, f, enemybase_runtime=enemybase(None))
        with self.assertRaisesRegex(ValueError, "EXP runtime"):
            run(s, f, exp_runtime=None)
        with self.assertRaisesRegex(ValueError, "target template"):
            run(s, f, enemybase_runtime=Recovered25EnemybaseRuntime({}))


if __name__ == "__main__":
    unittest.main()
