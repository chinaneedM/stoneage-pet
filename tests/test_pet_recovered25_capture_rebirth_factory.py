"""Exercise the actual shared coordinator success-only capture port.

Use the existing governance fixture stack, not an independent battle model.
Owner and encounter values are controlled local fixtures.
"""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType, SimpleNamespace
import unittest

from test_stoneage_local_runtime_session_coordinator import (
    _FakeStack, _battle_player_state,
)
from tools.pet_recovered25_capture_rebirth_factory import (
    CAPTURE_LOYALTY, wrap_ordinary_capture_factory, wrap_ordinary_capture_with_loyalty,
    resolve_capture_round_with_loyalty,
)
from tools.pet_recovered25_rebirth_shared_session import META
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_battle_round_model import (
    BattleCombatProfile, BattleCommand, BATTLE_COM_CAPTURE, BATTLE_COM_WAIT,
    OrdinaryCaptureContext, OrdinaryCaptureRolls,
)
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState, load_runtime_bootstrap_file
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_singleplayer_domain import (
    MapPosition, PetActor, PetSlot, PetGrowthState, EnemyVariantId, PetTemplateId,
)

ROOT = Path(__file__).resolve().parents[1]
OWNER = {"index": 1, "key": "OwnerAccount", "name": "OwnerName"}
RECEIPT = ROOT / "evidence/source-screen/recovered25-capture-rebirth-identity.json"


class TestCaptureRebirthFactory(unittest.TestCase):
    def test_permanent_source_lifecycle_receipt(self):
        path = ROOT / "evidence/source-screen/recovered25-source-lifecycle.json"
        raw = path.read_bytes()
        receipt = json.loads(path.with_name("recovered25-source-lifecycle-receipt.json").read_bytes())
        from hashlib import sha1
        self.assertEqual(len(raw),receipt["raw_bytes"])
        self.assertEqual(sha256(raw).hexdigest(),receipt["raw_sha256"])
        self.assertEqual(sha1(b"blob "+str(len(raw)).encode()+bytes(1)+raw).hexdigest(),receipt["raw_git_blob"])
        self.assertTrue(receipt["crc_verified"] and receipt["raw_matches_job_log"])
        report = json.loads(raw)
        self.assertEqual((report["floor"],report["area"],report["capture_group"],
            report["capture_variant"],report["template"]),(100,21,88,119,113))
        self.assertEqual([(b["enemy_exp"],b["ride_award"],b["level"],b["remaining_exp"],
            b["next_threshold"],b["levels_gained"]) for b in report["battle_results"]],
            [(3,1,1,1,2,0),(3,1,2,0,6,1)])
        self.assertEqual((report["capture_variable_ai"],report["final_variable_ai"],
            report["capture_fixed_ai"],report["refreshed_loyalty"]),(-4000,-3500,60,64))
        self.assertTrue(report["save_reload_verified"] and report["source_loaded"])
        self.assertFalse(report["stable_encounter_admission"])
        self.assertFalse(report["historical_official_deployment_verified"])
        self.assertFalse(report["full_original_process_started"])
        self.assertFalse(report["original_assets_published"])
        self.assertTrue(report["npc_locked"])
        self.assertEqual(receipt["official_closures"],0)

    def test_exact_native_receipt(self):
        raw = RECEIPT.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(),
            "717bf9e9eb8da58bee8b8660c78e1e8bc3bf4b81104f60a719567016370d6299")
        d = json.loads(raw)
        self.assertEqual(d["fallback_field_79"], 0)
        self.assertEqual(d["wild_field_79_sentinel"], 1079)
        self.assertEqual(d["prior_case_traces_unchanged"], 6)
        self.assertEqual(len(d["cases"]), 6)
        self.assertEqual(sum(c["success"] for c in d["cases"]), 3)
        for c in d["cases"]:
            self.assertEqual(c["owner"], OWNER if c["success"] else None)
            self.assertEqual(c["rebirth_count"], 0 if c["success"] else None)
        self.assertFalse(d["historical_official_deployment_verified"])
        self.assertFalse(d["reward_or_transfer_verified"])

    def test_actual_capture_settlement_and_filesystem_restore(self):
        self._capture_save_fixture(candidate=False)

    def test_service_capture_cap_success_failure_and_filesystem_restore(self):
        self._capture_save_fixture(candidate=True)

    def test_service_nonempty_roster_preserved_and_duplicate_rejected(self):
        self._capture_save_fixture(candidate=True, occupied=True)

    def _capture_save_fixture(self, *, candidate, occupied=False):
        from tools.pet_recovered25_capture_cap_adapter_candidate import apply_initial_capture_cap
        from tools.stoneage_recovered25_enemybase_runtime import Recovered25EnemybaseRuntime
        from tools.pet_recovered25_rebirth_shared_session import read_owned_pet_loyalty
        from tools.pet_recovered25_loyalty_model import visible_loyalty
        profile = load_runtime_bootstrap_file(
            ROOT / ".shared-governance/game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
        stack = _FakeStack(profile)
        stack.enemybase_runtime = Recovered25EnemybaseRuntime({
            88: replace(stack.enemybase_runtime.templates[88], ai=4)})
        with TemporaryDirectory() as tmp:
            store = LocalFilesystemPersistenceStore(Path(tmp))
            coordinator = LocalRuntimeSessionCoordinator(stack=stack, persistence=store)
            player_state = _battle_player_state()
            existing = PetActor(PetSlot(0), EnemyVariantId(700), PetTemplateId(88), None,
                {"name":"Existing pet", "level":5,"hp":100,"max_hp":100,
                 "attack":20,"defense":20,"quick":30,"exp":0,"max_exp":500},
                (), PetGrowthState(0,0,2000,2000,2000,2000,variable_ai=500))
            if occupied:
                player_state.pets[PetSlot(0)] = existing
            expected_prior = {PetSlot(0):existing} if occupied else {}
            capture_slot = PetSlot(1 if occupied else 0)
            session = LocalRuntimeSessionState(profile.contract_id,
                profile.runtime_world_profile, 1, MapPosition(1,0,0),
                player_state, frozenset({"capture-route"}))
            group = stack.request_encounter_group(session, group_roll=0)
            context = coordinator.start_group_battle(session, group,
                entry_count_roll=1, selection_rolls=(0,), birth_rolls=(
                    EnemyBirthRolls(level_roll=1, birth_offsets=(0,0,0,0),
                        spawn_allocation_rolls=(0,1,2,3,0,1,2,3,0,1)),))
            enemy = replace(context.battle.enemies[0], hp=10, max_hp=100,
                            quick=20, capturable=True, capture_default=99)
            context = replace(context, battle=replace(context.battle, enemies=(enemy,)))
            enemy_id = enemy.participant_id
            context = coordinator.begin_persistent_group_battle(
                context, slots={"player":0, enemy_id:10})
            birth = context.spawned_enemies[0].birth
            growth = PetGrowthState(birth.pet_rank, birth.alloc_point,
                birth.internal_vital, birth.internal_strength,
                birth.internal_toughness, birth.internal_dexterity)
            originals = []

            def factory(target, slot):
                pet = PetActor(PetSlot(slot), EnemyVariantId(target.source_variant_id),
                    PetTemplateId(target.source_template_id), None,
                    MappingProxyType({"level":target.level,"hp":10,"max_hp":100,
                        "exp":0,"max_exp":500,"mp":17,"max_mp":31,
                        "rename_flag":0,"free_name":"Fixture supplied",
                        "attack":target.attack,"defense":target.defense,
                        "quick":target.quick,"name":target.name}),
                    (), growth)
                originals.append(pet)
                return pet

            wrapped = wrap_ordinary_capture_with_loyalty(factory,
                world_profile=session.world_profile, owner=OWNER,
                owner_level=5, effective_charm=5, owner_transmigration=0,
                modai_by_template={88:4})
            profiles = {key: BattleCombatProfile(fixed_dex=dex, fixed_luck=luck,
                earth=0,water=0,fire=0,wind=0)
                for key,dex,luck in (("player",100,7),(enemy_id,20,0))}
            def resolve(roll, charm):
                options = dict(
                    commands={"player":BattleCommand(BATTLE_COM_CAPTURE,command2=10),
                              enemy_id:BattleCommand(BATTLE_COM_WAIT)},
                    initiative_random_subtracts={"player":0,enemy_id:0},
                    profiles=profiles, attack_rolls={},
                    capture_context=OrdinaryCaptureContext(
                        attacker_charm=charm, occupied_pet_slots=(0,) if occupied else ()), 
                    capture_rolls=OrdinaryCaptureRolls(capture_roll_1_100=roll),
                    defense_profile="newpower_70pct")
                if candidate:
                    return resolve_capture_round_with_loyalty(coordinator,context,
                        owner=OWNER,effective_charm=5,owner_transmigration=0,
                        captured_pet_factory=factory,**options)
                return coordinator.resolve_persistent_capture_round(context,
                    captured_pet_factory=wrapped,**options)

            # The low-charm, high-roll path must not create a local identity.
            failed_context, failure = resolve(100, 0)
            self.assertEqual(originals, [])
            if candidate:
                self.assertIs(apply_initial_capture_cap(context,failed_context,failure),failed_context)
            captured_context, result = resolve(1,100)
            if candidate:
                with self.assertRaisesRegex(ValueError,"unadjusted captured identity"):
                    apply_initial_capture_cap(context,captured_context,result)
            self.assertEqual(result.after.result,"victory")
            self.assertEqual(len(originals),1)
            self.assertNotIn(META, originals[0].state)
            self.assertNotIn(CAPTURE_LOYALTY, originals[0].state)
            self.assertEqual(session.player_state.pets,expected_prior)
            settled = coordinator.settle_persistent_group_battle_without_level_crossing(
                captured_context)
            pet = settled.player_state.pets[capture_slot]
            self.assertEqual(set(settled.player_state.pets), set(expected_prior) | {capture_slot})
            if occupied:
                self.assertEqual(settled.player_state.pets[PetSlot(0)],existing)
            self.assertEqual(pet.growth,replace(growth,variable_ai=-4000) if candidate else growth)
            self.assertEqual(pet.state[META],{"count":0,"owner_key":"OwnerAccount",
                "owner_name":"OwnerName","owner_index":1})
            self.assertEqual(pet.state["hp"],10)
            expected_observation = {
                "owner_level":5, "effective_charm":5, "owner_transmigration":0,
                "pet_level":pet.state["level"], "modai":4, "variable_ai":0,
                "owner_valid":True, "fixed_ai":100,
            }
            if candidate:
                expected_observation.update(pre_cap_fixed_ai=100,variable_ai=-4000,
                                            fixed_ai=60,initial_cap_only=True)
            self.assertEqual(pet.state[CAPTURE_LOYALTY],expected_observation)
            coordinator.save_game("capture",settled)
            restored = coordinator.continue_game("capture")
            self.assertEqual(restored.player_state.pets[capture_slot],pet)
            self.assertEqual(restored.player_state.pets,settled.player_state.pets)
            self.assertEqual(restored.world_flags,settled.world_flags)
            if candidate:
                self.assertEqual(read_owned_pet_loyalty(restored,slot=capture_slot,
                    owner=OWNER,effective_charm=5,enemybase_runtime=stack.enemybase_runtime,
                    owner_transmigration=0),
                    visible_loyalty(
                        owner_level=5,effective_charm=5,pet_level=pet.state["level"],
                        modai=4,owner_transmigration=0,owner_valid=True,variable_ai=-4000))

    def test_source_backed_spawn_to_owned_service(self):
        """Actual accepted numeric inputs; fixture world/skills/EXP, not native execution."""
        from tools.stoneage_recovered25_enemybase_runtime import Recovered25EnemybaseRuntime
        from tools.stoneage_recovered25_exp_runtime import Recovered25ExpRuntime
        from tools.pet_recovered25_rebirth_shared_session import read_owned_pet_loyalty
        from tools.pet_recovered25_loyalty_model import visible_loyalty
        from tools.stoneage_singleplayer_domain import PlayerState, PetSkill
        from tools.stoneage_battle_round_model import BATTLE_COM_ATTACK, OrdinaryAttackRolls
        from tools.stoneage_pet_growth_model import PetLevelGrowthRolls

        evidence = ROOT / "evidence/source-screen"
        def read_verified(stem):
            raw = (evidence / (stem+".json")).read_bytes()
            receipt = json.loads((evidence / (stem+"-receipt.json")).read_bytes())
            self.assertEqual(sha256(raw).hexdigest(), receipt["raw_sha256"])
            return json.loads(raw)
        creation = read_verified("recovered25-loaded-master-creation-return")
        capture = read_verified("recovered25-loaded-master-capture")
        native = creation["birth_preallocation"]
        saved = creation["saved_source_inputs"]
        tv, iv = saved["template"]["values"], saved["instance"]["values"]
        self.assertEqual((iv["ID"],tv["TEMPNO"]),(119,113))
        profile = load_runtime_bootstrap_file(
            ROOT / ".shared-governance/game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
        stack = _FakeStack(profile)
        # Bind only source-backed fields; unknown name/skill/EXP inputs remain
        # controlled fixture values, not an official template reconstruction.
        template = replace(stack.enemybase_runtime.templates[88],tempno=tv["TEMPNO"],
            name=None,graphic_id=tv["IMGNUMBER"],
            base_vital=tv["BASEVITAL"],base_strength=tv["BASESTR"],
            base_toughness=tv["BASETGH"],base_dexterity=tv["BASEDEX"],
            init_num=tv["INITNUM"],level_up_point=native["inputs"]["lvup_point"],
            ai=tv["MODAI"],capture_default=tv["GET"],
            skill_ids=(),skill_slot_ids=())
        stack.enemybase_runtime = Recovered25EnemybaseRuntime({113:template})
        stack.exp_runtime = Recovered25ExpRuntime(tuple([0,50]+[1000]*138),"fixture-exp")
        variant = replace(stack.encounter_runtime.enemies[700],enemy_id=iv["ID"],
            tempno=iv["TEMPNO"],level_min=iv["LV_MIN"],level_max=iv["LV_MAX"])
        group = replace(stack.encounter_runtime.groups[7],enemy_slots=((119,100),))
        stack.encounter_runtime.enemies = {119:variant}
        stack.encounter_runtime.groups = {7:group}
        stack.encounter_runtime.static_data = replace(stack.encounter_runtime.static_data,
            enemy_variants={119:variant},encounter_groups={7:group})
        with TemporaryDirectory() as tmp:
            coordinator = LocalRuntimeSessionCoordinator(stack=stack,
                persistence=LocalFilesystemPersistenceStore(Path(tmp)))
            for row in capture["cases"][:3]:
                with self.subTest(case=row["case"]):
                    ps = _battle_player_state()
                    ps.character = PlayerState(MappingProxyType({**ps.character.fields,
                        "level":row["owner_level"],"transmigrations":0}))
                    session = LocalRuntimeSessionState(profile.contract_id,
                        profile.runtime_world_profile,1,MapPosition(1,0,0),ps)
                    selection = stack.request_encounter_group(session,group_roll=0)
                    context = coordinator.start_group_battle(session,selection,
                        entry_count_roll=1,selection_rolls=(0,),birth_rolls=(
                            EnemyBirthRolls(level_roll=0,birth_offsets=tuple(native["offsets"]),
                                spawn_allocation_rolls=tuple(native["allocation"])),))
                    spawn = context.spawned_enemies[0]
                    b = spawn.birth
                    expected = native["native"]
                    self.assertEqual((b.pet_rank,b.alloc_point,b.internal_vital,
                        b.internal_strength,b.internal_toughness,b.internal_dexterity),
                        tuple(expected[k] for k in ("petrank","allocpoint","vital",
                            "strength","toughness","dexterity")))
                    work = creation["creation"]["work"]
                    enemy = spawn.participant
                    self.assertEqual((enemy.max_hp,enemy.attack,enemy.defense,enemy.quick),
                        tuple(work[k] for k in ("max_hp","attack_power","defence_power","quick")))
                    # Controlled injury only, as in the native capture evidence.
                    enemy = replace(context.battle.enemies[0],hp=1,name="source-numeric-fixture")
                    context = replace(context,battle=replace(context.battle,enemies=(enemy,)))
                    eid = enemy.participant_id
                    context = coordinator.begin_persistent_group_battle(context,slots={"player":0,eid:10})
                    inputs = {eid:dict(unchanged_birth_state=True,mp=0,max_mp=0,
                        rename_flag=0,free_name="",skills=(),
                        status_counters={k:0 for k in ("poison","paralysis","sleep","stone","drunk","confusion")})}
                    options = dict(owner=OWNER,effective_charm=row["effective_charm"],
                        commands={"player":BattleCommand(BATTLE_COM_CAPTURE,command2=10),
                                  eid:BattleCommand(BATTLE_COM_WAIT)},
                        initiative_random_subtracts={"player":0,eid:0},
                        profiles={key:BattleCombatProfile(fixed_dex=dex,fixed_luck=0,
                            earth=0,water=0,fire=0,wind=0) for key,dex in (("player",100),(eid,4))},
                        attack_rolls={},capture_context=OrdinaryCaptureContext(
                            attacker_charm=100,occupied_pet_slots=()),
                        capture_rolls=OrdinaryCaptureRolls(capture_roll_1_100=1),
                        defense_profile="newpower_70pct")
                    with self.assertRaisesRegex(ValueError,"exactly one"):
                        resolve_capture_round_with_loyalty(coordinator,context,**options)
                    with self.assertRaisesRegex(ValueError,"unknown spawned identity"):
                        resolve_capture_round_with_loyalty(coordinator,context,
                            spawn_capture_inputs_by_target_id={"unknown":inputs[eid]},**options)
                    with self.assertRaisesRegex(ValueError,"explicit live spawn inputs"):
                        resolve_capture_round_with_loyalty(coordinator,context,
                            spawn_capture_inputs_by_target_id={},**options)
                    with self.assertRaisesRegex(ValueError,"verified unchanged birth state"):
                        resolve_capture_round_with_loyalty(coordinator,context,
                            spawn_capture_inputs_by_target_id={eid:{**inputs[eid],"unchanged_birth_state":False}},**options)
                    after,result = resolve_capture_round_with_loyalty(coordinator,context,
                        spawn_capture_inputs_by_target_id=inputs,**options)
                    self.assertEqual(result.after.result,"victory")
                    settled = coordinator.settle_persistent_group_battle_without_level_crossing(after)
                    pet = settled.player_state.pets[PetSlot(0)]
                    self.assertEqual((pet.variant_id.value,pet.template_id.value),(119,113))
                    self.assertEqual(pet.growth,PetGrowthState(expected["petrank"],expected["allocpoint"],
                        expected["vital"],expected["strength"],expected["toughness"],expected["dexterity"],
                        row["owned"]["birth_fields"]["variable_ai"]))
                    self.assertEqual(pet.state["hp"],1)
                    self.assertEqual((pet.state["exp"],pet.state["max_exp"]),(0,50))
                    self.assertEqual(pet.state[CAPTURE_LOYALTY]["fixed_ai"],row["owned"]["fixed_ai"])
                    self.assertEqual(pet.state[CAPTURE_LOYALTY]["pre_cap_fixed_ai"],row["pre_cap"]["fixed_ai"])
                    coordinator.save_game(row["case"],settled)
                    restored = coordinator.continue_game(row["case"])
                    self.assertEqual(restored.player_state.pets[PetSlot(0)],pet)
                    current = read_owned_pet_loyalty(restored,slot=PetSlot(0),owner=OWNER,
                        effective_charm=row["effective_charm"],enemybase_runtime=stack.enemybase_runtime)
                    self.assertEqual(current,visible_loyalty(owner_level=row["owner_level"],
                        effective_charm=row["effective_charm"],pet_level=1,modai=150,
                        owner_transmigration=0,owner_valid=True,variable_ai=pet.growth.variable_ai))
                    self.assertEqual(session.player_state.pets,{})
                    # The level-one owner case remains capture-only: its fixture
                    # player EXP threshold would also cross on the next battle.
                    if row["owner_level"] != 35:
                        continue
                    # Continue the actual saved individual, not a fresh pet.
                    encounter = stack.request_encounter_group(restored,group_roll=0)
                    battle = coordinator.start_group_battle(restored,encounter,
                        entry_count_roll=1,selection_rolls=(0,),birth_rolls=(
                            EnemyBirthRolls(level_roll=0,birth_offsets=tuple(native["offsets"]),
                                spawn_allocation_rolls=tuple(native["allocation"])),),
                        ride_pet_slot=0)
                    opponent = replace(battle.battle.enemies[0],hp=1,max_hp=1,
                        defense=0,quick=10)
                    battle = replace(battle,battle=replace(battle.battle,enemies=(opponent,)))
                    oid = opponent.participant_id
                    battle = coordinator.begin_persistent_group_battle(battle,slots={"player":0,oid:10})
                    battle,victory = coordinator.resolve_persistent_attack_wait_round(battle,
                        commands={"player":BattleCommand(BATTLE_COM_ATTACK,command2=10),
                                  oid:BattleCommand(BATTLE_COM_WAIT)},
                        initiative_random_subtracts={"player":0,oid:0},
                        profiles={key:BattleCombatProfile(fixed_dex=dex,fixed_luck=0,
                            earth=0,water=0,fire=0,wind=0) for key,dex in (("player",100),(oid,10))},
                        attack_rolls={"player":OrdinaryAttackRolls(dodge_roll_1_10000=10000,
                            critical_roll_1_10000=10000,damage_roll=0,minimum_damage_roll_0_1=1)},
                        defense_profile="newpower_70pct")
                    self.assertEqual(victory.after.result,"victory")
                    self.assertEqual(victory.after.pending_exp_by_participant_id["pet:0"],60)
                    # The accepted descendant native growth receipt establishes
                    # ten draws, rank-dependent factor and +500 VARIABLEAI.
                    # Independent hand-calculated endpoint increments for
                    # packed base 12/20/18/27 and bins 3/3/2/2, factors
                    # 5.5 and 6.0 (exactly representable in binary32).
                    rolls = (0,1,2,3,0,1,2,3,0,1)
                    rank_roll,increments = ((550,(82,126,110,159)) if
                        row["case"]=="ordinary_success" else (600,(90,138,120,174)))
                    with self.assertRaisesRegex(ValueError,"exactly one growth roll bundle"):
                        coordinator.settle_persistent_group_battle_with_recovered25_exp(
                            battle,pet_level_growth_rolls_by_slot={0:()})
                    grown = coordinator.settle_persistent_group_battle_with_recovered25_exp(
                        battle,pet_level_growth_rolls_by_slot={0:(PetLevelGrowthRolls(rolls,rank_roll),)})
                    new_pet = grown.player_state.pets[PetSlot(0)]
                    self.assertEqual((new_pet.state["level"],new_pet.state["exp"],
                        new_pet.state["max_exp"]),(2,10,1000))
                    fields = ("internal_vital","internal_strength","internal_toughness","internal_dexterity")
                    self.assertEqual(tuple(getattr(new_pet.growth,k)-getattr(pet.growth,k)
                        for k in fields),increments)
                    self.assertEqual(new_pet.growth.pet_rank,pet.growth.pet_rank)
                    self.assertEqual(new_pet.growth.alloc_point,pet.growth.alloc_point)
                    self.assertEqual(new_pet.growth.variable_ai,pet.growth.variable_ai+500)
                    self.assertEqual(new_pet.state[CAPTURE_LOYALTY],pet.state[CAPTURE_LOYALTY])
                    self.assertEqual(new_pet.state[META],pet.state[META])
                    self.assertEqual(restored.player_state.pets[PetSlot(0)],pet)
                    coordinator.save_game(row["case"]+"-grown",grown)
                    resumed = coordinator.continue_game(row["case"]+"-grown")
                    self.assertEqual(resumed.player_state.pets[PetSlot(0)],new_pet)
                    now = read_owned_pet_loyalty(resumed,slot=PetSlot(0),owner=OWNER,
                        effective_charm=row["effective_charm"],enemybase_runtime=stack.enemybase_runtime)
                    self.assertEqual(now,visible_loyalty(owner_level=row["owner_level"],
                        effective_charm=row["effective_charm"],pet_level=2,modai=150,
                        owner_transmigration=0,owner_valid=True,variable_ai=new_pet.growth.variable_ai))

    def test_native_refresh_boundary_and_explicit_inputs(self):
        evidence = ROOT / "evidence/source-screen"
        raw = (evidence / "recovered25-capture-refresh-boundary.json").read_bytes()
        receipt = json.loads((evidence /
            "recovered25-capture-refresh-boundary-receipt.json").read_bytes())
        self.assertEqual(len(raw), receipt["raw_bytes"])
        self.assertEqual(sha256(raw).hexdigest(), receipt["raw_sha256"])
        report = json.loads(raw)
        cases = report["complete_capture_cases"]
        self.assertEqual(len(cases), 9)
        success = [case for case in cases.values() if case["capture_result"] == 1]
        self.assertEqual(len(success), 4)
        for case in cases.values():
            if case["capture_result"] == 0:
                self.assertEqual(case["events"], [])
                self.assertIsNone(case["captured_record_at_return"])
                continue
            events = case["events"]
            notices = [i for i, event in enumerate(events)
                       if event["event"] == "status_request"]
            refresh = [i for i, event in enumerate(events)
                       if event["event"] == "compliance_call"
                       and event.get("call_va") == 0x538603]
            self.assertEqual(len(notices), 2)
            self.assertEqual(len(refresh), 1)
            self.assertLess(max(notices), refresh[0])
            self.assertIn(case["captured_record_at_return"]["fixed_ai"], (10,20))

        target = SimpleNamespace(source_variant_id=1, source_template_id=2)
        pet = PetActor(PetSlot(0), EnemyVariantId(1), PetTemplateId(2), None,
            {"level":40}, (), PetGrowthState(1,1,1,1,1,1))
        opts = dict(world_profile="recovered25", owner=OWNER,
                    owner_level=20, effective_charm=30, owner_transmigration=0)
        def wrap(candidate, modifiers):
            return wrap_ordinary_capture_with_loyalty(
                lambda *_:candidate, **opts, modai_by_template=modifiers)
        projected = wrap(pet, {2:50})(target,0)
        self.assertEqual(projected.state[CAPTURE_LOYALTY]["fixed_ai"],33)
        self.assertNotIn(CAPTURE_LOYALTY, pet.state)
        with self.assertRaisesRegex(ValueError,"lacks explicit MODAI"):
            wrap(pet, {})(target,0)
        with self.assertRaisesRegex(ValueError,"variable_ai must be zero"):
            wrap(replace(pet,growth=replace(pet.growth,variable_ai=1)),{2:50})(target,0)
        with self.assertRaisesRegex(ValueError,"existing loyalty observation"):
            wrap(replace(pet,state={"level":40,CAPTURE_LOYALTY:{}}),{2:50})(target,0)

    def test_refuse_wrong_profile_and_reused_identity(self):
        def unused(*args):
            raise AssertionError("must not call")
        with self.assertRaisesRegex(ValueError,"ordinary capture"):
            wrap_ordinary_capture_factory(unused,world_profile="tw10",owner=OWNER)
        with self.assertRaisesRegex(ValueError,"explicit local capture owner"):
            wrap_ordinary_capture_factory(unused,world_profile="recovered25",owner={})
        target = SimpleNamespace(source_variant_id=1,source_template_id=2)
        existing = PetActor(PetSlot(0),EnemyVariantId(1),PetTemplateId(2),None,
            {META:{"count":1}},(),PetGrowthState(1,1,1,1,1,1))
        f = wrap_ordinary_capture_factory(lambda *_:existing,
            world_profile="recovered25",owner=OWNER)
        with self.assertRaisesRegex(ValueError,"existing rebirth identity"):
            f(target,0)


if __name__ == "__main__":
    unittest.main()
