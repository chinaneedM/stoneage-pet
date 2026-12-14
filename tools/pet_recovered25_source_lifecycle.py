"""Bounded same-bundle offline lifecycle: never export raw assets or save files.

World geometry, encounter/master data, EXP and capture-item requirements use
existing version-bound loaders. Owner, effective charm, battle decisions and
RNG are explicit controls; no claim of native process or natural play.
"""
from argparse import ArgumentParser
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType, SimpleNamespace

from test_stoneage_local_runtime_session_coordinator import _battle_player_state
from tools.stoneage_pet_presentation_events import roster_snapshot, presentation_transition
from tools.pet_recovered25_capture_rebirth_factory import (
    CAPTURE_LOYALTY, resolve_capture_round_with_loyalty,
)
from tools.pet_recovered25_rebirth_shared_session import META, read_owned_pet_loyalty
from tools.pet_recovered25_loyalty_model import visible_loyalty
from tools.stoneage_battle_round_model import (
    BattleCombatProfile, BattleCommand, BATTLE_COM_CAPTURE, BATTLE_COM_WAIT,
    BATTLE_COM_ATTACK, OrdinaryCaptureContext, OrdinaryCaptureRolls, OrdinaryAttackRolls,
)
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState, load_runtime_bootstrap_file
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_pet_growth_model import PetLevelGrowthRolls
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_recovered25_world_profile_adapter import Recovered25WorldProfileAdapter
from tools.stoneage_recovered25_encounter_runtime import load_recovered25_encounter_runtime, _area
from tools.stoneage_encount_chain_probe import parse_encount
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime
from tools.stoneage_recovered25_exp_runtime import load_recovered25_exp_runtime
from tools.stoneage_recovered25_enemy_exp_runtime import load_recovered25_enemy_exp_runtime
from tools.stoneage_recovered25_capture_items import load_recovered25_capture_items
from tools.stoneage_tw10_25_encounter_bridge import active_encounter_area
from tools.stoneage_singleplayer_domain import MapPosition, PlayerState, PetSlot, PetSkill, HistoricalStaticData

ROOT = Path(__file__).resolve().parents[1]
SHARED = ROOT / ".shared-governance"
OWNER = {"index": 1, "key": "OwnerAccount", "name": "OwnerName"}
ARCHIVE_SHA = "d71e2e6766e8eac9f3fd1a8d3ab910b4b903daaf5f26f4077f07660d0102faa5"


def digest(path):
    with path.open("rb") as stream:
        h = sha256()
        for chunk in iter(lambda: stream.read(1024*1024), b""):
            h.update(chunk)
        return h.hexdigest()


def receipt(stem):
    path = ROOT / "evidence/source-screen" / (stem + ".json")
    raw = path.read_bytes()
    meta = json.loads(path.with_name(stem+"-receipt.json").read_bytes())
    assert sha256(raw).hexdigest() == meta["raw_sha256"]
    return json.loads(raw)


def rebirth_bridge(coordinator, session, stack, *, observe=None):
    """Join the actual captured/grown/reloaded target to the existing rebirth adapter.

    The level-130 state, helper and inventory are explicitly controlled copies.
    No claim that natural progression or helper acquisition has been completed.
    """
    from tools.pet_recovered25_rebirth_base_projection import apply_rebirth_with_base_projection
    from tools.pet_recovered25_rebirth_shared_session import EVENT_71
    from tools.stoneage_singleplayer_domain import (
        PetActor, PetGrowthState, PetTemplateId, EnemyVariantId,
        InventorySlot, InventoryItem, ItemTemplateId,
    )
    from tools.stoneage_player_growth_model import base_derived_stats

    target = session.player_state.pets[PetSlot(0)]
    assert target.state["level"] == 2 and target.state[META]["count"] == 0
    assert (target.variant_id.value, target.template_id.value) == (119, 113)
    base, exp = stack.enemybase_runtime, stack.exp_runtime
    args = dict(owner=OWNER, enemybase_runtime=base, exp_runtime=exp,
                offsets=(-2,2,-1,1), destinations=(0,1,2,3,0,1,2,3,0,1),
                pre_equipment_only=True)
    # The adapter currently rejects levels outside the joined native domain;
    # this is not evidence for the original outer dialogue eligibility rule.
    try:
        apply_rebirth_with_base_projection(session, **args)
    except ValueError as error:
        assert "outside joined native caller fixture domain" in str(error)
    else:
        raise AssertionError("unqualified low-level rebirth accepted")
    assert session.player_state.pets[PetSlot(0)] == target

    # Maintain the actual captured individual's identity, growth allocation,
    # owner metadata and skills; level override is only a controlled input.
    qualified = replace(target, state=MappingProxyType({
        **target.state, "level":130, "exp":0, "max_exp":exp.threshold(130)}))
    no_helper = replace(session, player_state=replace(
        session.player_state, pets={PetSlot(0):qualified}))
    rejected, result, trace = apply_rebirth_with_base_projection(no_helper, **args)
    assert result == 0 and not trace and rejected == no_helper

    helper_template = base.templates[718]
    assert helper_template.tempno == 718
    helper = PetActor(PetSlot(1), EnemyVariantId(1001), PetTemplateId(718), None,
        MappingProxyType({"level":79, "hp":900, "max_hp":900,
            "max_skill_slots":5, "exp":0, "max_exp":exp.threshold(79),
            "name":helper_template.name, META:dict(target.state[META])}),
        (), PetGrowthState(1, (43<<24)|(7<<16)|(19<<8)|3, 100,200,300,400,3))
    # Same controlled item identities as the native caller fixtures.
    inventory = {InventorySlot(i):InventoryItem(InventorySlot(i),ItemTemplateId(v),
                  MappingProxyType({"name":str(v)})) for i,v in enumerate((19625,19624))}
    before = replace(no_helper, player_state=replace(no_helper.player_state,
        pets={PetSlot(0):qualified,PetSlot(1):helper},inventory=inventory,
        default_pet_slot=PetSlot(1)))
    coordinator.save_game("rebirth-controlled-before",before)
    snapshot = roster_snapshot(before.player_state)
    reborn, result, trace = apply_rebirth_with_base_projection(before, **args)
    if observe is not None:
        observe(presentation_transition(snapshot, reborn.player_state, phase="rebirth_settled"))
    assert result == 1 and trace[-1] == ["event",71]
    assert set(reborn.player_state.pets) == {PetSlot(0)}
    assert reborn.player_state.default_pet_slot is None
    assert set(reborn.player_state.inventory) == {InventorySlot(1)}
    assert EVENT_71 in reborn.world_flags and EVENT_71 not in before.world_flags
    new = reborn.player_state.pets[PetSlot(0)]
    assert (new.variant_id,new.template_id,new.skills)==(target.variant_id,target.template_id,target.skills)
    assert new.state[META]["count"]==1
    assert all(new.state[META][k]==target.state[META][k] for k in ("owner_key","owner_name","owner_index"))
    assert (new.state["level"],new.state["exp"],new.state["max_exp"])==(1,0,exp.threshold(1))
    stats=base_derived_stats(new.growth.internal_vital,new.growth.internal_strength,
                             new.growth.internal_toughness,new.growth.internal_dexterity)
    assert (new.state["hp"],new.state["max_hp"],new.state["attack"],new.state["defense"],new.state["quick"])==(
        stats["max_hp"],stats["max_hp"],stats["attack_power"],stats["defence_power"],stats["quick"])
    coordinator.save_game("rebirth-controlled-after",reborn)
    reloaded=coordinator.continue_game("rebirth-controlled-after")
    if observe is not None:
        observe(presentation_transition(roster_snapshot(reborn.player_state), reloaded.player_state, phase="save_reloaded"))
    assert reloaded.player_state.pets[PetSlot(0)]==new
    assert reloaded.player_state.inventory==reborn.player_state.inventory
    assert reloaded.player_state.default_pet_slot is None and EVENT_71 in reloaded.world_flags
    restored_before=coordinator.continue_game("rebirth-controlled-before")
    assert restored_before.player_state.pets==before.player_state.pets
    assert restored_before.player_state.inventory==inventory
    assert session.player_state.pets[PetSlot(0)]==target
    return {"actual_target_level":2,"controlled_target_level":130,
            "controlled_helper_template":718,"controlled_helper_level":79,
            "low_level_adapter_rejected":True,"missing_helper_no_effect":True,
            "target_variant":119,"target_template":113,"reborn_level":1,
            "rebirth_count":1,"next_exp":exp.threshold(1),
            "helper_removed":True,"selected_helper_cleared":True,
            "one_item_removed_one_retained":True,"event71_persisted":True,
            "owner_and_identity_preserved":True,"save_reload_verified":True,
            "input_snapshot_unchanged":True,"natural_eligibility_verified":False,
            "natural_helper_acquisition_verified":False,"pre_equipment_projection_only":True}


def notify(observer, branch, number, transition):
    if observer is not None:
        from tools.pet_settlement_observer import SettlementNotice
        observer.receive(SettlementNotice.capture(observer.run, branch, number, transition))


def post_rebirth_growth(coordinator, session, stack, battle, common, *, earlier_save='rebirth-controlled-after',
                        grown_save='rebirth-grown', settlement_observer=None, branch="rebirth"):
    """Resume the saved reborn individual through the existing source battle loop.

    Source encounter/EXP tables and controlled battle rolls are the same as R2.
    Unlike the original captured pet, use the new rebirth allocation and rank.
    """
    from tools.pet_recovered25_rebirth_shared_session import EVENT_71
    from tools.stoneage_pet_growth_model import (
        RANK_ROLL_RANGES, unpack_growth_base, pet_level_increments,
        adjust_pet_variable_ai,
    )
    exp = stack.exp_runtime
    original = session.player_state.pets[PetSlot(0)]
    assert (original.state["level"], original.state["exp"], original.state["max_exp"]) == (1,0,2)
    assert original.state[META]["count"] == 1 and EVENT_71 in session.world_flags
    assert session.player_state.default_pet_slot is None
    initial_inventory=dict(session.player_state.inventory)
    rolls = (0,1,2,3,0,1,2,3,0,1)
    rank_roll = RANK_ROLL_RANGES[original.growth.pet_rank][0]
    fields = ("internal_vital","internal_strength","internal_toughness","internal_dexterity")
    expected_inc = pet_level_increments(
        unpack_growth_base(original.growth.alloc_point), original.growth.pet_rank,
        rolls, rank_roll)
    reports = []
    for number in (1, 2):
        snapshot = roster_snapshot(session.player_state) if settlement_observer is not None else None
        before = session.player_state.pets[PetSlot(0)]
        group, ctx = battle(session,100,1,ride=0)
        assert (group.area_index,group.group_id)==(21,89)
        opponent=ctx.spawned_enemies[0]
        assert (opponent.variant.enemy_id,opponent.birth.level)==(120,3)
        raw=opponent.participant.reward_exp
        assert raw==stack.enemy_exp_runtime.spawn_reward(opponent)==3
        enemy=replace(ctx.battle.enemies[0],hp=1)
        ctx=replace(ctx,battle=replace(ctx.battle,enemies=(enemy,)))
        eid=enemy.participant_id
        ctx=coordinator.begin_persistent_group_battle(ctx,slots={"player":0,eid:10})
        ctx,result=coordinator.resolve_persistent_attack_wait_round(ctx,
            attack_rolls={"player":OrdinaryAttackRolls(dodge_roll_1_10000=10000,
                critical_roll_1_10000=10000,damage_roll=0,minimum_damage_roll_0_1=1)},
            **common(ctx,BATTLE_COM_ATTACK))
        assert result.after.result=="victory"
        award=result.after.pending_exp_by_participant_id["pet:0"]
        assert award==raw*60//100==1
        level=before.state["level"]
        remainder=before.state["exp"]+award
        gains=0
        while remainder>=exp.threshold(level):
            remainder-=exp.threshold(level)
            level+=1
            gains+=1
        session=coordinator.settle_persistent_group_battle_with_recovered25_exp(ctx,
            pet_level_growth_rolls_by_slot={0:tuple(PetLevelGrowthRolls(rolls,rank_roll)
                                                    for _ in range(gains))})
        after=session.player_state.pets[PetSlot(0)]
        assert (after.state["level"],after.state["exp"],after.state["max_exp"])==(
            level,remainder,exp.threshold(level))
        assert after.growth.alloc_point==original.growth.alloc_point
        assert after.growth.pet_rank==original.growth.pet_rank
        assert tuple(getattr(after.growth,k)-getattr(before.growth,k) for k in fields)==tuple(
            gains*d for d in expected_inc)
        assert after.growth.variable_ai==adjust_pet_variable_ai(before.growth.variable_ai,500*gains)
        assert after.state[META]==original.state[META]
        assert (after.variant_id,after.template_id,after.skills)==(
            original.variant_id,original.template_id,original.skills)
        assert set(session.player_state.pets)=={PetSlot(0)}
        assert session.player_state.inventory==initial_inventory
        assert EVENT_71 in session.world_flags
        if settlement_observer is not None:
            event = presentation_transition(snapshot, session.player_state, phase="battle_settled", result=result)
            event["growth"] = dict(rank=after.growth.pet_rank, allocation=after.growth.alloc_point,
                ai_before=before.growth.variable_ai, ai_after=after.growth.variable_ai,
                increments=[getattr(after.growth, k)-getattr(before.growth, k) for k in fields])
            notify(settlement_observer, branch, number, event)
        reports.append({"award":award,"level":level,"exp":remainder,"levels_gained":gains,
                        "next_exp":exp.threshold(level)})
    assert [(r["level"],r["exp"],r["levels_gained"]) for r in reports]==[(1,1,0),(2,0,1)]
    coordinator.save_game(grown_save,session)
    restored=coordinator.continue_game(grown_save)
    if settlement_observer is not None:
        settlement_observer.close(branch)
    assert restored.player_state.pets[PetSlot(0)]==after
    assert restored.player_state.inventory==session.player_state.inventory
    assert EVENT_71 in restored.world_flags
    assert coordinator.continue_game(earlier_save).player_state.pets[PetSlot(0)]==original
    return {"battles":reports,"target_template":original.template_id.value,
            "target_variant":original.variant_id.value,"rebirth_count":after.state[META]["count"],
            "new_rank":original.growth.pet_rank,"new_alloc_point":original.growth.alloc_point,
            "growth_increment":list(expected_inc),"variable_ai_before":original.growth.variable_ai,
            "variable_ai_after":after.growth.variable_ai,
            "same_saved_identity":True,"earlier_save_unchanged":True,
            "helper_not_restored":True,"save_reload_verified":True,
            "controlled_rebirth_inputs":True,"natural_eligibility_verified":False}


def source_reward_progression(coordinator, session, stack, archive, exe, *, complete=False, battle=None, common=None, settlement_observer=None):
    """Reuse source-grant and shared growth to remove direct level/helper overrides.

    The initial gate flags and EXP awards remain explicit controlled inputs.
    No natural quest completion, item reward delivery or level-130 combat claim.
    """
    from tools.pet_recovered25_quest_grant_candidate import (
        apply_ordered_source_gate_candidate, fixture_flags, REWARD_META,
        apply_completion_candidate, verify_completion_source, read_ordered_fixture_flags,
    )
    from tools.pet_recovered25_starter_new_game_candidate import SourceStarterMasters
    from tools.pet_recovered25_reward_rebirth_progression_probe import grow
    from tools.pet_recovered25_rebirth_base_projection import apply_rebirth_with_base_projection
    from tools.pet_recovered25_rebirth_shared_session import EVENT_71
    from tools.stoneage_local_runtime_core import encode_local_runtime_session

    target=session.player_state.pets[PetSlot(0)]
    assert target.state["level"]==2 and target.template_id.value==113
    assert target.variant_id.value==119
    original=encode_local_runtime_session(session)
    masters=SourceStarterMasters.load(archive,exe,additional_status_templates=(718,))
    assert masters.exp.values==stack.exp_runtime.values
    assert masters.templates.templates[113]==stack.enemybase_runtime.templates[113]
    birth=EnemyBirthRolls(1,(0,0,0,0),(0,1,2,3,0,1,2,3,0,1))
    # The earlier battle fixture uses a generic character name; bind the
    # explicit local owner consistently before using the source-grant adapter.
    named=replace(session,player_state=replace(session.player_state,
        character=PlayerState(MappingProxyType({**session.player_state.character.fields,
                                                "name":OWNER["name"]}))))
    ready=replace(named,world_flags=named.world_flags|fixture_flags({4,69},{70}))
    prefix="source-helper-complete" if complete else "source-helper"
    if complete:
        witness=verify_completion_source(exe.parent/"data/npc/king/event69_7")
        granted,helper,created,flag_trace=apply_completion_candidate(
            ready,masters=masters,owner=OWNER,roll_factory=lambda _:birth,
            item_outcome=True,source_witness=witness,accept_mode=0)
        assert created and flag_trace==(("set_end",70),)
        assert read_ordered_fixture_flags(granted)==({4,69,70},{70})
        reward_items=[(k,v) for k,v in granted.player_state.inventory.items()
                      if v.template_id.value==19624]
        assert len(reward_items)==1
        assert reward_items[0][0].value in range(5,20)
        assert reward_items[0][1].view["controlled_identity_only"] is True
    else:
        granted,helper=apply_ordered_source_gate_candidate(ready,masters=masters,owner=OWNER,
                                                            roll_factory=lambda _:birth)
    assert (helper.variant_id.value,helper.template_id.value,helper.slot.value)==(1479,718,1)
    assert helper.state["level"]==1 and helper.state[REWARD_META]["source_initial_status_loaded"]
    assert granted.player_state.pets[PetSlot(0)]==target
    if complete:
        assert len(granted.player_state.inventory)==len(session.player_state.inventory)+1
        assert all(granted.player_state.inventory[k]==v for k,v in session.player_state.inventory.items())
    else:
        assert granted.player_state.inventory==session.player_state.inventory
    coordinator.save_game(prefix+"-granted",granted)
    starting=coordinator.continue_game(prefix+"-granted")
    assert starting.player_state.pets==granted.player_state.pets
    session130,target_awards=grow(starting,PetSlot(0),130,masters.exp)
    helper78,helper_awards=grow(session130,PetSlot(1),78,masters.exp)
    args=dict(owner=OWNER,enemybase_runtime=masters.templates,exp_runtime=masters.exp,
              offsets=(0,0,0,0),destinations=(0,1,2,3,0,1,2,3,0,1),
              pre_equipment_only=True)
    refused,result,trace=apply_rebirth_with_base_projection(helper78,**args)
    assert result==0 and not trace and refused==helper78
    eligible,last_award=grow(helper78,PetSlot(1),79,masters.exp)
    assert len(target_awards)==128 and len(helper_awards)+len(last_award)==78
    assert eligible.player_state.pets[PetSlot(0)].growth.alloc_point==target.growth.alloc_point
    assert eligible.player_state.pets[PetSlot(1)].state[REWARD_META]==helper.state[REWARD_META]
    coordinator.save_game(prefix+"-eligible",eligible)
    eligible=coordinator.continue_game(prefix+"-eligible")
    before=encode_local_runtime_session(eligible)
    reborn,result,trace=apply_rebirth_with_base_projection(eligible,**args)
    assert result==1 and encode_local_runtime_session(eligible)==before
    assert set(reborn.player_state.pets)=={PetSlot(0)} and EVENT_71 in reborn.world_flags
    new=reborn.player_state.pets[PetSlot(0)]
    assert (new.variant_id,new.template_id,new.skills)==(target.variant_id,target.template_id,target.skills)
    assert new.state[META]["count"]==1 and new.state["level"]==1
    coordinator.save_game(prefix+"-reborn",reborn)
    restored=coordinator.continue_game(prefix+"-reborn")
    assert encode_local_runtime_session(restored)==encode_local_runtime_session(reborn)
    assert encode_local_runtime_session(coordinator.continue_game(prefix+"-eligible"))==before
    assert encode_local_runtime_session(session)==original
    extra={}
    if complete:
        # 19624 is outside the native rebirth deletion ranges. Its controlled
        # identity remains; completing rebirth must not reset the reward gate.
        assert restored.player_state.inventory==granted.player_state.inventory
        assert read_ordered_fixture_flags(restored)==({4,69,70},{70})
        def no_rng(_):
            raise AssertionError("repeat reward consumed RNG")
        def reject_repeat(s):
            payload=encode_local_runtime_session(s)
            try:
                apply_completion_candidate(s,masters=masters,owner=OWNER,roll_factory=no_rng,
                    item_outcome=True,source_witness=witness,accept_mode=0)
            except ValueError as exc:
                assert str(exc)=="ordered source reward block not selected"
            else:
                raise AssertionError("completed helper reward repeated")
            assert encode_local_runtime_session(s)==payload
        reject_repeat(starting)
        reject_repeat(restored)
        post=post_rebirth_growth(coordinator,restored,stack,battle,common,
             earlier_save=prefix+"-reborn", grown_save=prefix+"-grown",
             settlement_observer=settlement_observer, branch="completion")
        final=coordinator.continue_game(prefix+"-grown")
        assert read_ordered_fixture_flags(final)==({4,69,70},{70})
        assert final.player_state.inventory==granted.player_state.inventory
        reject_repeat(final)
        extra={"controlled_item_identity":19624,"item_retained_after_rebirth_and_growth":True,
               "completion_end70_retained":True,"repeat_reward_refused_before_rng":True,
               "natural_item_allocation_verified":False,"post_rebirth_growth":post}
    return {**extra,"target_template":113,"target_variant":119,"source_helper_template":718,
            "source_helper_variant":1479,"target_levels_earned":len(target_awards),
            "helper_levels_earned":len(helper_awards)+len(last_award),
            "target_controlled_award_sum":sum(target_awards),
            "helper_controlled_award_sum":sum(helper_awards)+sum(last_award),
            "helper78_refused":True,"helper79_consumed":True,"rebirth_count":1,
            "reborn_level":1,"save_reload_verified":True,"prior_save_unchanged":True,
            "direct_level_overrides":False,"manual_helper_construction":False,
            "controlled_gate_flags":True,"controlled_exp_awards":True,
            "natural_quest_or_combat_leveling_verified":False,"item_reward_delivered":complete}


def run(archive, exe, *, rebirth_stage=False, reentry_stage=False, reward_stage=False, completion_stage=False,
        independent_pet_stage=False, observe=None, settlement_observer=None, round_review=None):
    if not __debug__:
        raise RuntimeError("controlled source replay requires Python assertions enabled")
    if round_review is not None and (not independent_pet_stage or not callable(round_review)):
        raise ValueError("round review requires the explicit participation stage")

    # Keep the seven legacy phases and the two alternative trials separate.
    # Only the immutable projection crosses this boundary, after settlement.
    def emit(before, player, phase, result=None, *, number=None):
        if observe is None and settlement_observer is None:
            return
        transition = presentation_transition(before, player, phase=phase, result=result)
        if number is not None:
            notify(settlement_observer, "progression", number, transition)
        if observe is not None:
            observe(transition)

    if completion_stage:
        reward_stage=True
    if reward_stage:
        reentry_stage=True
    if reentry_stage:
        rebirth_stage=True
    assert digest(archive) == ARCHIVE_SHA
    data, setup = exe.parent / "data", exe.parent / "setup.cf"
    provenance = json.loads((SHARED / "research/recovered/STONEAGE-O21-ENCOUNTER-TWO-NAMED-PET-SOURCE-R1.json").read_bytes())
    creation = receipt("recovered25-loaded-master-creation-return")
    captures = receipt("recovered25-loaded-master-capture")
    assert provenance["original_sources"]["mixed25_rar"]["sha256"] == ARCHIVE_SHA
    for name in ("encount.txt","group1.txt","enemy.txt","enemybase.txt"):
        assert digest(data/name) == provenance["original_sources"][name]["sha256"]
    assert digest(setup) == creation["saved_source_inputs"]["member_sha256"]["setup.cf"]
    profile = load_runtime_bootstrap_file(SHARED/"game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    # Floor100 is a changed map represented in materializable topology,
    # but its encounters are excluded by the stable encounter loader.
    # Preserve that boundary: test a bounded later-recovered encounter
    # projection on the actual materializable topology, not production
    # encounter admission or tile/collision/transition coverage.
    world = Recovered25WorldProfileAdapter.from_repository(profile)
    stable_runtime = load_recovered25_encounter_runtime(data_dir=data,setup=setup)
    map100 = world.topology.maps[100]
    assert (map100.width,map100.height) == (800,800)
    assert all(a.floor != 100 for a in stable_runtime.encounter_areas)
    lineage = (SHARED/"research/recovered/STONEAGE-TW10-FIELDMAP-LINEAGE-R1.txt").read_text()
    changed, = [line for line in lineage.splitlines() if line.startswith("CHANGED|path=100.dat|")]
    assert "size_a=800x800|size_b=800x800" in changed
    _, rows, bad, _ = parse_encount(data/"encount.txt")
    assert bad == 0
    areas = tuple(_area(row) for row in rows if row["floor"] == 100)
    assert len(areas) == 45
    # Use the original shared-loader groups/enemies, without filtering weights
    # or substituting missing groups. Any selected invalid reference fails.
    static = HistoricalStaticData(encounter_areas=areas,
        encounter_groups=stable_runtime.groups,enemy_variants=stable_runtime.enemies)
    projection = SimpleNamespace(encounter_areas=areas,groups=static.encounter_groups,
        enemies=static.enemy_variants,static_data=static)
    stack = Recovered25LocalRuntimeStack(profile=profile,
        world_adapter=world,
        region_provider=None, transition_resolver=None, transition_evaluator=None,
        fresh_start_factory=None,
        encounter_runtime=projection,
        enemybase_runtime=load_recovered25_enemybase_runtime(data_dir=data,setup=setup),
        exp_runtime=load_recovered25_exp_runtime(data_dir=data,setup=setup),
        enemy_exp_runtime=load_recovered25_enemy_exp_runtime(exe),
        capture_items=load_recovered25_capture_items(exe))
    exp = stack.exp_runtime
    assert (exp.threshold(1),exp.threshold(2)) == (2,6)
    runtime = stack.encounter_runtime
    area, = [a for a in runtime.encounter_areas if a.index == 21]
    assert (area.floor,area.min_x,area.min_y,area.max_x,area.max_y) == (100,582,399,783,560)
    assert tuple((i,w) for i,w in area.group_slots if i>=0 and w>0) == (
        (88,50),(91,50),(89,10),(92,10),(1230,100))
    assert runtime.groups[88].enemy_slots[0] == (119,1)
    assert (runtime.enemies[119].tempno,runtime.enemies[119].level_min,
        runtime.enemies[119].level_max,runtime.enemies[119].exp_override) == (113,1,1,-1)
    assert (runtime.enemies[120].tempno,runtime.enemies[120].level_min,
        runtime.enemies[120].level_max) == (113,2,3)
    template = stack.enemybase_runtime.templates[113]
    assert template.name == provenance["source_named_pet_links"][0]["pet_name_original_CP950"]
    assert 113 in stack.enemybase_runtime.consensus_name_template_ids
    assert stack.capture_items.slots_for_capture(113,{}) == ()
    # Resolve actual overlapping source rectangles, not a fabricated area.
    position = next(MapPosition(100,x,y) for y in range(area.min_y,area.max_y+1)
        for x in range(area.min_x,area.max_x+1)
        if active_encounter_area(runtime.encounter_areas,floor=100,x=x,y=y) == area
        and stack.world_adapter.topology.is_valid_position(MapPosition(100,x,y)))
    native = creation["birth_preallocation"]
    b = native["native"]
    rolls = tuple(native["allocation"])
    offsets = tuple(native["offsets"])
    ps = _battle_player_state()
    ps.character = PlayerState(MappingProxyType({**ps.character.fields,
        "level":35,"transmigrations":0,"max_exp":exp.threshold(35)}))
    original = LocalRuntimeSessionState(profile.contract_id,profile.runtime_world_profile,1,position,ps)
    row = next(c for c in captures["cases"] if c["case"] == "ordinary_success")
    with TemporaryDirectory() as tmp:
        coordinator = LocalRuntimeSessionCoordinator(stack,LocalFilesystemPersistenceStore(Path(tmp)))
        def battle(session, group_roll, level_roll, ride=None, allies=()):
            group = stack.request_encounter_group(session,group_roll=group_roll)
            ctx = coordinator.start_group_battle(session,group,entry_count_roll=1,
                selection_rolls=(0,),birth_rolls=(EnemyBirthRolls(level_roll,offsets,rolls),),
                ride_pet_slot=ride,allied_pet_slots=allies)
            return group,ctx
        def common(ctx, command):
            eid = ctx.battle.enemies[0].participant_id
            return dict(commands={"player":BattleCommand(command,command2=10),
                eid:BattleCommand(BATTLE_COM_WAIT)},
                initiative_random_subtracts={"player":0,eid:0},
                profiles={key:BattleCombatProfile(fixed_dex=dex,fixed_luck=0,
                    earth=0,water=0,fire=0,wind=0) for key,dex in (("player",100),(eid,4))},
                defense_profile="newpower_70pct")
        group,ctx = battle(original,0,0)
        assert (group.area_index,group.group_id) == (21,88)
        spawn = ctx.spawned_enemies[0]
        assert (spawn.variant.enemy_id,spawn.template.tempno) == (119,113)
        birth = spawn.birth
        assert (birth.pet_rank,birth.alloc_point,birth.internal_vital,birth.internal_strength,
            birth.internal_toughness,birth.internal_dexterity) == tuple(
            b[k] for k in ("petrank","allocpoint","vital","strength","toughness","dexterity"))
        assert spawn.participant.reward_exp == stack.enemy_exp_runtime.spawn_reward(spawn)
        enemy = replace(ctx.battle.enemies[0],hp=1)
        ctx = replace(ctx,battle=replace(ctx.battle,enemies=(enemy,)))
        eid = enemy.participant_id
        ctx = coordinator.begin_persistent_group_battle(ctx,slots={"player":0,eid:10})
        # Skill identity/order comes from source; view metadata, MP and live
        # counters are explicit fixture inputs, not asserted as native values.
        inputs = {eid:dict(unchanged_birth_state=True,mp=0,max_mp=0,rename_flag=0,
            free_name="",skills=tuple(PetSkill(i,MappingProxyType({})) for i in birth.skill_ids),
            status_counters={k:0 for k in ("poison","paralysis","sleep","stone","drunk","confusion")})}
        ctx,result = resolve_capture_round_with_loyalty(coordinator,ctx,owner=OWNER,
            effective_charm=row["effective_charm"],spawn_capture_inputs_by_target_id=inputs,
            attack_rolls={},capture_context=OrdinaryCaptureContext(attacker_charm=100,occupied_pet_slots=()),
            capture_rolls=OrdinaryCaptureRolls(capture_roll_1_100=1),**common(ctx,BATTLE_COM_CAPTURE))
        assert result.after.result == "victory"
        snapshot = roster_snapshot(original.player_state)
        session = coordinator.settle_persistent_group_battle_without_level_crossing(ctx)
        emit(snapshot, session.player_state, "capture_settled", result)
        pet = session.player_state.pets[PetSlot(0)]
        assert (pet.state["level"],pet.state["exp"],pet.state["max_exp"]) == (1,0,2)
        assert pet.growth.variable_ai == row["owned"]["birth_fields"]["variable_ai"]
        assert pet.state[CAPTURE_LOYALTY]["fixed_ai"] == row["owned"]["fixed_ai"]
        coordinator.save_game("captured",session)
        snapshot = roster_snapshot(session.player_state)
        session = coordinator.continue_game("captured")
        emit(snapshot, session.player_state, "save_reloaded")
        assert session.player_state.pets[PetSlot(0)] == pet
        # Isolate both participation modes from the identical captured save.
        # The existing mounted progression and presentation event stream must
        # remain unchanged. The optional report is a controlled offline replay,
        # not proof of native selection, natural eligibility or SPR playback.
        participation = None
        if independent_pet_stage:
            coordinator.save_game("participation-baseline",session)
            baseline = roster_snapshot(session.player_state)
            modes = {}
            for mode in ("independent","mounted_only"):
                mounted = mode == "mounted_only"
                trial = coordinator.continue_game("participation-baseline")
                assert roster_snapshot(trial.player_state) == baseline
                before = trial.player_state.pets[PetSlot(0)]
                assert (before.variant_id.value,before.template_id.value,
                        before.state["graphic_id"]) == (119,113,100297)
                assert before == pet and before.state["hp"] > 0
                group,ctx = battle(trial,100,1,ride=0 if mounted else None,
                                   allies=() if mounted else (0,))
                assert (group.area_index,group.group_id) == (21,89)
                opponent = ctx.spawned_enemies[0]
                assert (opponent.variant.enemy_id,opponent.template.tempno,
                        opponent.birth.level) == (120,113,3)
                raw = stack.enemy_exp_runtime.spawn_reward(opponent)
                assert opponent.participant.reward_exp == raw
                if mounted:
                    assert not ctx.battle.allied_pets
                    actor = ctx.battle.ride_pet
                    assert actor is not None
                else:
                    assert ctx.battle.ride_pet is None
                    actor, = ctx.battle.allied_pets
                assert (actor.participant_id,actor.source_pet_slot,
                        actor.source_variant_id,actor.source_template_id) == ("pet:0",0,119,113)
                enemy = replace(ctx.battle.enemies[0],hp=1)
                ctx = replace(ctx,battle=replace(ctx.battle,enemies=(enemy,)))
                eid = enemy.participant_id
                slots = {"player":0,eid:10}
                kwargs = common(ctx,BATTLE_COM_ATTACK if mounted else BATTLE_COM_WAIT)
                attacker = "player" if mounted else "pet:0"
                if not mounted:
                    slots["pet:0"] = 1
                    kwargs["commands"]["pet:0"] = BattleCommand(BATTLE_COM_ATTACK,command2=10)
                    kwargs["initiative_random_subtracts"]["pet:0"] = 0
                    kwargs["profiles"]["pet:0"] = BattleCombatProfile(
                        fixed_dex=80,fixed_luck=0,earth=0,water=0,fire=0,wind=0)
                ctx = coordinator.begin_persistent_group_battle(ctx,slots=slots)
                previous_context = ctx
                ctx,result = coordinator.resolve_persistent_attack_wait_round(ctx,
                    attack_rolls={attacker:OrdinaryAttackRolls(
                        dodge_roll_1_10000=10000,critical_roll_1_10000=10000,
                        damage_roll=0,minimum_damage_roll_0_1=1)},**kwargs)
                assert result.after.result == "victory"
                attacks = [e for e in result.round.events if e.command1 == BATTLE_COM_ATTACK]
                attack, = attacks
                assert attack.participant_id == attacker
                assert attack.slot == (0 if mounted else 1)
                assert (attack.resolved_target_slot,attack.target_hp_before,
                        attack.target_hp_after) == (10,1,0)
                assert attack.damage > 0
                assert any(e.participant_id == "pet:0" for e in result.round.events) == (not mounted)
                from tools.pet_battle_visual_handoff import owned_attack_events
                handoffs=owned_attack_events(previous_context,ctx,result)
                if mounted:
                    if handoffs:
                        raise ValueError("mounted owner attack attributed to pet")
                else:
                    handoff,=handoffs
                    if (handoff.owner_slot,handoff.battle_slot,handoff.template_id,
                        handoff.variant_id,handoff.graphic_id,handoff.target_slot,
                        handoff.damage,handoff.native_action_code,
                        handoff.native_action_mapping_verified)!=(0,1,113,119,100297,10,1,None,False):
                        raise ValueError("independent attack identity differs")
                award = result.after.pending_exp_by_participant_id["pet:0"]
                assert award > 0
                if mounted:
                    assert award == raw*60//100
                level = before.state["level"]
                remaining = before.state["exp"] + award
                while remaining >= exp.threshold(level):
                    remaining -= exp.threshold(level)
                    level += 1
                rolls_for_levels = tuple(PetLevelGrowthRolls((0,1,2,3,0,1,2,3,0,1),600)
                                         for _ in range(level-before.state["level"]))
                settled = coordinator.settle_persistent_group_battle_with_recovered25_exp(ctx,
                    pet_level_growth_rolls_by_slot={0:rolls_for_levels})
                owned = settled.player_state.pets[PetSlot(0)]
                assert (owned.state["level"],owned.state["exp"],owned.state["max_exp"]) == (
                    level,remaining,exp.threshold(level))
                assert (owned.variant_id,owned.template_id,owned.state["graphic_id"]) == (
                    before.variant_id,before.template_id,before.state["graphic_id"])
                assert owned.state[META] == before.state[META]
                assert owned.state[CAPTURE_LOYALTY] == before.state[CAPTURE_LOYALTY]
                transition = presentation_transition(baseline,settled.player_state,
                                                     phase="battle_settled",result=result)
                notify(settlement_observer, mode, 1, transition)
                coordinator.save_game("participation-"+mode,settled)
                restored = coordinator.continue_game("participation-"+mode)
                if settlement_observer is not None:
                    settlement_observer.close(mode)
                assert restored.player_state.pets[PetSlot(0)] == owned
                reload_event = presentation_transition(roster_snapshot(settled.player_state),
                    restored.player_state,phase="save_reloaded")
                assert not reload_event["changes"]
                assert not reload_event["battle_events"]
                assert roster_snapshot(restored.player_state) == roster_snapshot(settled.player_state)
                if round_review is not None:
                    from tools.stoneage_singleplayer_persistence import encode_persistent_state
                    def saved_bytes():
                        return {f.name: f.read_bytes() for f in Path(tmp).iterdir() if f.is_file()}
                    persisted_before = saved_bytes()
                    owned_before = encode_persistent_state(trial.player_state)
                    owned_after = encode_persistent_state(restored.player_state)
                    round_review(mode,previous_context,ctx,result,
                        templates=stack.enemybase_runtime.templates,
                        pre_player=trial.player_state,post_player=restored.player_state)
                    if (saved_bytes()!=persisted_before
                            or encode_persistent_state(trial.player_state)!=owned_before
                            or encode_persistent_state(restored.player_state)!=owned_after):
                        raise ValueError("round review modified owned state or actual save bytes")
                modes[mode] = dict(source_enemy_variant=120,source_enemy_template=113,
                    source_enemy_level=3,enemy_reward_exp=raw,pet_exp_award=award,
                    attacker=attacker,owner_slot=0,battle_slot=attack.slot,
                    controlled_enemy_hp=1,transition=transition,reload_event=reload_event,
                    saved_pet_equal=True)
            assert modes["independent"]["enemy_reward_exp"] == modes["mounted_only"]["enemy_reward_exp"]
            unchanged = coordinator.continue_game("participation-baseline")
            assert unchanged.player_state.pets[PetSlot(0)] == pet
            assert roster_snapshot(unchanged.player_state) == baseline
            assert roster_snapshot(session.player_state) == baseline
            participation = dict(schema="stoneage.pet.recovered25.independent-participation.r1",
                variant=119,template=113,graphic=100297,baseline=baseline,modes=modes,
                same_baseline_retained=True,source_loaded=True,controlled_commands=True,
                controlled_rng=True,controlled_enemy_hp=True,native_action_mapping_verified=False,
                original_runtime_verified=False,natural_participation_verified=False,
                official_identity_verified=False,npc_locked=True)
        # Same source area, level-3 wild variant120 of the same template.
        # Select group89 via its original positive-weight interval.
        reports = []
        level_rolls = (0,1,2,3,0,1,2,3,0,1)
        for battle_number in range(1, 9):
            snapshot = roster_snapshot(session.player_state)
            before = session.player_state.pets[PetSlot(0)]
            group,ctx = battle(session,100,1,ride=0)
            assert (group.area_index,group.group_id) == (21,89)
            opponent = ctx.spawned_enemies[0]
            assert (opponent.variant.enemy_id,opponent.birth.level) == (120,3)
            raw = opponent.participant.reward_exp
            assert raw == stack.enemy_exp_runtime.spawn_reward(opponent)
            enemy = replace(ctx.battle.enemies[0],hp=1)
            ctx = replace(ctx,battle=replace(ctx.battle,enemies=(enemy,)))
            eid = enemy.participant_id
            ctx = coordinator.begin_persistent_group_battle(ctx,slots={"player":0,eid:10})
            ctx,result = coordinator.resolve_persistent_attack_wait_round(ctx,
                attack_rolls={"player":OrdinaryAttackRolls(dodge_roll_1_10000=10000,
                    critical_roll_1_10000=10000,damage_roll=0,minimum_damage_roll_0_1=1)},
                **common(ctx,BATTLE_COM_ATTACK))
            assert result.after.result == "victory"
            award = result.after.pending_exp_by_participant_id["pet:0"]
            assert before.state["level"] <= 8
            assert award == raw*60//100 and award > 0
            # Independently walk exact loaded thresholds; do not guess
            # one level per battle now that the original table is bound.
            level = before.state["level"]
            remainder = before.state["exp"] + award
            while remainder >= exp.threshold(level):
                remainder -= exp.threshold(level)
                level += 1
            gains = level-before.state["level"]
            session = coordinator.settle_persistent_group_battle_with_recovered25_exp(ctx,
                pet_level_growth_rolls_by_slot={0:tuple(PetLevelGrowthRolls(level_rolls,600)
                    for _ in range(gains))})
            emit(snapshot, session.player_state, "battle_settled", result, number=battle_number)
            after = session.player_state.pets[PetSlot(0)]
            assert (after.state["level"],after.state["exp"],after.state["max_exp"]) == (
                level,remainder,exp.threshold(level))
            assert after.growth.pet_rank == pet.growth.pet_rank
            assert after.growth.alloc_point == pet.growth.alloc_point
            fields = ("internal_vital","internal_strength","internal_toughness","internal_dexterity")
            assert tuple(getattr(after.growth,k)-getattr(before.growth,k) for k in fields) == tuple(
                gains*d for d in (90,138,120,174))
            assert after.growth.variable_ai == before.growth.variable_ai+500*gains
            assert after.state[META] == pet.state[META]
            assert after.state[CAPTURE_LOYALTY] == pet.state[CAPTURE_LOYALTY]
            reports.append(dict(enemy_variant=120,enemy_level=3,enemy_exp=raw,ride_award=award,
                levels_gained=gains,level=level,remaining_exp=remainder,next_threshold=exp.threshold(level)))
            if gains:
                break
        assert reports[-1]["levels_gained"] > 0
        coordinator.save_game("grown",session)
        snapshot = roster_snapshot(session.player_state)
        resumed = coordinator.continue_game("grown")
        if settlement_observer is not None:
            settlement_observer.close("progression")
        emit(snapshot, resumed.player_state, "save_reloaded")
        assert resumed.player_state.pets[PetSlot(0)] == after
        loyalty = read_owned_pet_loyalty(resumed,slot=PetSlot(0),owner=OWNER,
            effective_charm=row["effective_charm"],enemybase_runtime=stack.enemybase_runtime)
        assert loyalty == visible_loyalty(owner_level=35,effective_charm=row["effective_charm"],
            pet_level=after.state["level"],modai=150,owner_transmigration=0,
            owner_valid=True,variable_ai=after.growth.variable_ai)
        assert not original.player_state.pets
        bridge = rebirth_bridge(coordinator,resumed,stack,observe=observe) if rebirth_stage else None
        reentry = post_rebirth_growth(coordinator,coordinator.continue_game("rebirth-controlled-after"),stack,battle,common,
            settlement_observer=settlement_observer) if reentry_stage else None
        reward = source_reward_progression(coordinator,resumed,stack,archive,exe) if reward_stage else None
        completion = source_reward_progression(coordinator,resumed,stack,archive,exe,complete=True,battle=battle,common=common,
            settlement_observer=settlement_observer) if completion_stage else None
    return dict(schema="stoneage.pet.recovered25.source_lifecycle.r5" if completion_stage else ("stoneage.pet.recovered25.source_lifecycle.r4" if reward_stage else ("stoneage.pet.recovered25.source_lifecycle.r3" if reentry_stage else ("stoneage.pet.recovered25.source_lifecycle.r2" if rebirth_stage else "stoneage.pet.recovered25.source_lifecycle.r1"))),
        **({"independent_pet_participation":participation} if independent_pet_stage else {}),
        **({"completion_reward_progression":completion} if completion_stage else {}),
        **({"source_reward_progression":reward} if reward_stage else {}),
        **({"post_rebirth_growth":reentry} if reentry_stage else {}),
        **({"rebirth_bridge":bridge} if rebirth_stage else {}),
        archive_sha256=ARCHIVE_SHA,source_loaded=True,shared_encounter_stack_methods=True,
        stable_encounter_admission=False,materializable_topology_used=True,
        changed_map_encounter_projection=True,source_floor_area_count=len(areas),
        area=21,floor=100,position=[position.x,position.y],capture_group=88,
        capture_variant=119,template=113,capture_level=1,initial_threshold=2,
        capture_fixed_ai=pet.state[CAPTURE_LOYALTY]["fixed_ai"],
        capture_variable_ai=pet.growth.variable_ai,growth_group=89,
        battle_results=reports,final_variable_ai=after.growth.variable_ai,
        refreshed_loyalty=loyalty,save_reload_verified=True,
        source_skill_identity_only=True,scripted_rng=True,controlled_hp=True,
        full_original_process_started=False,historical_official_deployment_verified=False,
        original_assets_published=False,npc_locked=True)


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--archive",type=Path,required=True)
    parser.add_argument("--exe",type=Path,required=True)
    parser.add_argument("--rebirth-stage",action="store_true")
    parser.add_argument("--reentry-stage",action="store_true")
    parser.add_argument("--reward-stage",action="store_true")
    parser.add_argument("--completion-stage",action="store_true")
    parser.add_argument("--independent-pet-stage",action="store_true")
    parser.add_argument("--observe-events",action="store_true")
    args=parser.parse_args()
    events=[]
    result=run(args.archive,args.exe,rebirth_stage=args.rebirth_stage,reentry_stage=args.reentry_stage,
        reward_stage=args.reward_stage,completion_stage=args.completion_stage,
        independent_pet_stage=args.independent_pet_stage,
        observe=events.append if args.observe_events else None)
    print(json.dumps({"lifecycle":result,"presentation_events":events} if args.observe_events else result,sort_keys=True))
