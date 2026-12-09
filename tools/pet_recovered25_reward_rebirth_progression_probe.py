"""Join source-born starter and ordered-gate helper718 to existing rebirth.

Controlled EXP awards and explicit RNG bundles, not natural combat leveling,
original dialogue eligibility, native rebirth process or new gameplay policy.
The probe does not alter production growth or rebirth behavior.
"""
import argparse
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType

from tools.pet_recovered25_quest_grant_candidate import (
    apply_ordered_source_gate_candidate, fixture_flags, REWARD_META,
)
from tools.pet_recovered25_starter_owned import OwnedStarterPlayerFactory, verified_grant_evidence
from tools.pet_recovered25_starter_new_game_candidate import SourceStarterMasters
from tools.pet_recovered25_starter_selection import Recovered25StarterSelection
from tools.pet_recovered25_rebirth_shared_session import META, EVENT_71
from tools.pet_recovered25_rebirth_base_projection import apply_rebirth_with_base_projection
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_pet_growth_model import (
    PetLevelGrowthRolls, RANK_ROLL_RANGES, unpack_growth_base, resolve_pet_exp_growth_transition,
)
from tools.stoneage_player_growth_model import base_derived_stats
from tools.stoneage_singleplayer_domain import PetSlot, PersistentPlayerState, PlayerState, PetGrowthState
from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file, encode_local_runtime_session
from tools.stoneage_recovered25_world_profile_adapter import Recovered25WorldProfileAdapter, Recovered25FreshStartFactory
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore

ROOT=Path(__file__).resolve().parents[1]
DRAWS=(0,1,2,3,0,1,2,3,0,1)

def grow(session, slot, level, exp):
    """Controlled single-threshold awards use shared arithmetic and base projection.

    Explicit test projection follows existing allied settlement, including HP
    clamp and preserved birth identity. No synthetic battle result is created.
    """
    old=session.player_state.pets[slot]
    pet=old
    awards=[]
    while pet.state["level"]<level:
        f=pet.state
        g=pet.growth
        assert f["max_exp"]==exp.threshold(f["level"])
        amount=f["max_exp"]-f["exp"]
        t=resolve_pet_exp_growth_transition(f["level"],f["exp"],amount,f["max_exp"],
            profile=exp.profile,next_max_exp_by_level=exp.thresholds(),
            growth_base=unpack_growth_base(g.alloc_point),rank=g.pet_rank,
            current_internal_stats=(g.internal_vital,g.internal_strength,g.internal_toughness,g.internal_dexterity),
            current_variable_ai=g.variable_ai,
            level_rolls=(PetLevelGrowthRolls(DRAWS,RANK_ROLL_RANGES[g.pet_rank][0]),))
        assert t.levels_gained==1 and t.end_level==f["level"]+1 and t.end_exp==0
        v=t.growth.end_internal_stats
        stats=base_derived_stats(*v)
        pet=replace(pet,state=MappingProxyType({**f,"level":t.end_level,"exp":t.end_exp,
            "max_exp":t.next_max_exp,"max_hp":stats["max_hp"],"hp":min(f["hp"],stats["max_hp"]),
            "attack":stats["attack_power"],"defense":stats["defence_power"],"quick":stats["quick"]}),
            growth=PetGrowthState(g.pet_rank,g.alloc_point,*v,t.growth.end_variable_ai))
        awards.append(amount)
    assert pet.state["level"]==level
    assert (pet.variant_id,pet.template_id,pet.skills,pet.state[META])==(old.variant_id,old.template_id,old.skills,old.state[META])
    assert pet.growth.alloc_point==old.growth.alloc_point and pet.growth.pet_rank==old.growth.pet_rank
    return replace(session,player_state=replace(session.player_state,pets={**session.player_state.pets,slot:pet})), awards

def derive(archive,exe):
    verified_grant_evidence()
    masters=SourceStarterMasters.load(archive,exe,additional_status_templates=(718,))
    profile=load_runtime_bootstrap_file(ROOT/".shared-governance/game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    world=Recovered25WorldProfileAdapter.from_repository(profile)
    owner=dict(index=1,key="rebirth-test-owner",name="rebirth-test")
    birth=EnemyBirthRolls(1,(0,0,0,0),DRAWS)
    def base(_):
        return PersistentPlayerState(character=PlayerState(MappingProxyType(dict(
            name=owner["name"],level=1,exp=0,max_exp=masters.exp.threshold(1),
            hp=40,max_hp=40,attack=10,defense=10,quick=10,mp=0,max_mp=0,
            transmigrations=0,charm=50))))
    factory=OwnedStarterPlayerFactory(masters,Recovered25StarterSelection(),base,
                                      lambda _:birth,lambda _:dict(owner))
    stack=Recovered25LocalRuntimeStack(profile=profile,world_adapter=world,
        region_provider=None,transition_resolver=None,transition_evaluator=None,
        fresh_start_factory=Recovered25FreshStartFactory(world,factory),
        enemybase_runtime=masters.templates,exp_runtime=masters.exp)
    with TemporaryDirectory() as tmp:
        c=LocalRuntimeSessionCoordinator(stack,LocalFilesystemPersistenceStore(Path(tmp)))
        initial=c.new_game(1)
        target=initial.player_state.pets[PetSlot(0)]
        ready=replace(initial,world_flags=initial.world_flags|fixture_flags({4,69},{70}))
        granted,helper=apply_ordered_source_gate_candidate(ready,masters=masters,owner=owner,roll_factory=lambda _:birth)
        assert helper.template_id.value==718 and helper.slot==PetSlot(1)
        assert granted.player_state.pets[PetSlot(0)]==target
        assert helper.state[REWARD_META]["source_initial_status_loaded"]
        c.save_game("births",granted)
        before=c.persistence.load("births")
        session=c.continue_game("births")
        session,t_awards=grow(session,PetSlot(0),130,masters.exp)
        session,h_awards=grow(session,PetSlot(1),78,masters.exp)
        def rebirth(s):
            return apply_rebirth_with_base_projection(s,owner=owner,enemybase_runtime=masters.templates,
                exp_runtime=masters.exp,offsets=(0,0,0,0),destinations=DRAWS,pre_equipment_only=True)
        refused,result,trace=rebirth(session)
        assert result==0 and not trace and refused==session
        session,one_award=grow(session,PetSlot(1),79,masters.exp)
        assert session.player_state.pets[PetSlot(1)].state[REWARD_META]==helper.state[REWARD_META]
        c.save_game("eligible",session)
        eligible=c.continue_game("eligible")
        encoded=encode_local_runtime_session(eligible)
        after,result,trace=rebirth(eligible)
        assert result==1 and encode_local_runtime_session(eligible)==encoded
        assert set(after.player_state.pets)=={PetSlot(0)} and EVENT_71 in after.world_flags
        new=after.player_state.pets[PetSlot(0)]
        assert new.state["level"]==1 and new.state[META]["count"]==1
        assert (new.template_id,new.variant_id,new.skills)==(target.template_id,target.variant_id,target.skills)
        assert after.player_position==eligible.player_position and after.player_state.character==eligible.player_state.character
        c.save_game("reborn",after)
        resumed=c.continue_game("reborn")
        assert encode_local_runtime_session(resumed)==encode_local_runtime_session(after)
        trained,post_awards=grow(resumed,PetSlot(0),2,masters.exp)
        assert trained.player_state.pets[PetSlot(0)].state[META]==new.state[META]
        c.save_game("trained",trained)
        assert encode_local_runtime_session(c.continue_game("trained"))==encode_local_runtime_session(trained)
        assert c.persistence.load("births")==before
        return {"schema":"stoneage.pet.recovered25.reward_rebirth_progression_probe.r1",
            "target_template":target.template_id.value,"helper_template":helper.template_id.value,
            "target_levels":len(t_awards),"helper_levels":len(h_awards)+len(one_award),
            "target_award_sum":sum(t_awards),"helper_award_sum":sum(h_awards)+sum(one_award),
            "helper78_refused":True,"helper79_consumed":True,"target_rebirth_count":1,
            "post_rebirth_level":2,"post_rebirth_award":sum(post_awards),
            "side_effect_trace":trace,"actual_save_reload":True,"prior_save_unchanged":True,
            "controlled_exp_awards":True,"direct_level_overrides":False,
            "natural_battle_leveling_verified":False,"native_dialogue_or_full_process_verified":False,
            "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
