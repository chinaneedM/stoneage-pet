"""Source-qualified starter ownership using the existing offline schema.

Only numeric birth and owner binding are promoted. Other candidate defaults,
full character startup, serial generation and loyalty refresh timing remain open.
"""
from argparse import ArgumentParser
from dataclasses import dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType
from typing import Callable

from tools.pet_recovered25_starter_new_game_candidate import SourceStarterMasters, CandidateStarterPlayerFactory, evidence
from tools.pet_recovered25_starter_selection import Recovered25StarterSelection
from tools.pet_recovered25_rebirth_shared_session import META, read_owned_pet_loyalty
from tools.pet_recovered25_loyalty_model import visible_loyalty
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_singleplayer_domain import PetSlot, PersistentPlayerState, PlayerState
from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file
from tools.stoneage_recovered25_world_profile_adapter import Recovered25WorldProfileAdapter, Recovered25FreshStartFactory
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore

ROOT=Path(__file__).resolve().parents[1]
GRANT_META="recovered25_starter_grant"
SCALE=1<<31


def verified_grant_evidence():
    report=evidence("recovered25-starter-owned-fields")
    assert report["baseline_cases_reproduced"]==6
    assert report["completed_positive_grants"]==6
    assert report["completed_negative_guards"]==2
    positives=[c for c in report["cases"] if c["owner_projection"] is not None]
    assert len(positives)==6
    for c in positives:
        p=c["owner_projection"]
        assert c["returned"] and c["result"]>=0 and not c["blocked"]
        assert c["birth_differential"]["exact_match"]
        assert p["birth_fields_retained"] and p["shared_combat_projection_matches"]
        assert p["owner_account_matches"] and p["owner_name_matches"]
        assert p["pet_type"]==3 and p["serial_present"] and p["rebirth_count"]==0
        assert p["fixed_ai_at_grant_return"]==0
    return positives


def bind_starter_owner(state,owner):
    """Bind a newly generated starter; never reset existing owned pets."""
    if not isinstance(state,PersistentPlayerState) or state.character is None:
        raise ValueError("new character required")
    if (set(owner)!={"index","key","name"} or type(owner["index"]) is not int
        or owner["index"]<0 or any(not isinstance(owner[k],str) or not owner[k]
                                   for k in ("key","name"))):
        raise ValueError("explicit local owner required")
    if state.character.fields.get("name")!=owner["name"]:
        raise ValueError("owner name mismatch")
    slot=PetSlot(0)
    if set(state.pets)!={slot}:
        raise ValueError("saved setup requires one starter")
    pet=state.pets[slot]
    if (pet.slot!=slot or pet.growth is None or pet.state.get("level")!=1
        or pet.growth.variable_ai!=0 or pet.state.get("recovered25_starter_candidate") is not True
        or META in pet.state or GRANT_META in pet.state):
        raise ValueError("requires unbound new starter")
    fields=dict(pet.state)
    fields[META]={"count":0,"owner_key":owner["key"],"owner_name":owner["name"],
                  "owner_index":owner["index"]}
    fields[GRANT_META]={"fixed_ai_at_grant_return":0,
                        "numeric_birth_native_verified":True,
                        "owner_binding_native_verified":True,
                        "commercial_serial_persisted":False,
                        "status_defaults_candidate":True}
    return replace(state,pets={slot:replace(pet,state=MappingProxyType(fields))})


@dataclass
class OwnedStarterPlayerFactory:
    masters: SourceStarterMasters
    selection: Recovered25StarterSelection
    player_factory: Callable
    roll_factory: Callable
    owner_factory: Callable

    def __call__(self,ordinal):
        base=CandidateStarterPlayerFactory(self.masters,self.selection,
                                          self.player_factory,self.roll_factory)
        state=base(ordinal)
        pet=state.pets[PetSlot(0)]
        fields=dict(pet.state)
        status=self.masters.initial_status_by_template[pet.template_id.value]
        # Source-owned values supersede earlier illustrative zero defaults.
        fields.update(status)
        template=self.masters.templates.templates[pet.template_id.value]
        assert tuple(s.template_id for s in pet.skills)==template.skill_ids
        state=replace(state,pets={pet.slot:replace(pet,state=MappingProxyType(fields))})
        bound=bind_starter_owner(state,self.owner_factory(ordinal))
        pet=bound.pets[PetSlot(0)]
        fields=dict(pet.state)
        fields[GRANT_META]={**fields[GRANT_META],
            "source_initial_status_verified":True,
            "initial_skill_slot_ids":list(template.skill_slot_ids),
            "status_defaults_candidate":True}
        return replace(bound,pets={pet.slot:replace(pet,state=MappingProxyType(fields))})


def run(archive,exe,*,follow_loop=False):
    witnesses=verified_grant_evidence()
    statuses=evidence("recovered25-starter-status-fields")
    status_cases=[c for c in statuses['cases'] if c['status_projection'] is not None]
    assert len(status_cases)==len(witnesses)==6
    masters=SourceStarterMasters.load(archive,exe)
    profile=load_runtime_bootstrap_file(ROOT/".shared-governance/game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    world=Recovered25WorldProfileAdapter.from_repository(profile)
    owner={"index":1,"key":"local-test-key","name":"local-test"}
    def base(_):
        return PersistentPlayerState(character=PlayerState(MappingProxyType({
            "name":owner["name"],"level":1,"exp":0,"max_exp":masters.exp.threshold(1),
            "hp":40,"max_hp":40,"attack":10,"defense":10,"quick":10,"mp":0,"max_mp":0,
            "transmigrations":0,"charm":50})))
    cases=[]
    follow_cases=[]
    with TemporaryDirectory() as tmp:
        for i,witness in enumerate(witnesses):
            enemy=witness["enemy"]
            raw=witness["raw_roll"]
            offsets=(raw*5//SCALE-2,)*4
            allocations=(raw*4//SCALE,)*10
            factory=OwnedStarterPlayerFactory(masters,Recovered25StarterSelection(),
                base,lambda _:EnemyBirthRolls(1,offsets,allocations),lambda _:dict(owner))
            stack=Recovered25LocalRuntimeStack(profile=profile,world_adapter=world,
                region_provider=None,transition_resolver=None,transition_evaluator=None,
                fresh_start_factory=Recovered25FreshStartFactory(world,factory),
                enemybase_runtime=masters.templates,exp_runtime=masters.exp)
            coordinator=LocalRuntimeSessionCoordinator(stack,LocalFilesystemPersistenceStore(Path(tmp)))
            session=coordinator.new_game(enemy)
            pet=session.player_state.pets[PetSlot(0)]
            n=witness["owned_fields"]
            p=witness["owner_projection"]
            assert (pet.variant_id.value,pet.template_id.value)==(enemy,n["template"])
            assert (pet.growth.pet_rank,pet.growth.alloc_point,pet.growth.internal_vital,
                pet.growth.internal_strength,pet.growth.internal_toughness,
                pet.growth.internal_dexterity,pet.growth.variable_ai)==tuple(
                n[k] for k in ("petrank","allocpoint","vital","strength","toughness","dexterity","variable_ai"))
            status_witness=status_cases[i]
            assert (status_witness["enemy"],status_witness["raw_roll"])==(enemy,raw)
            native_status=status_witness["status_projection"]
            assert all(native_status["source_equal"].values())
            assert all(native_status["local_zero_defaults_equal"].values())
            assert native_status["skill_slots_exact_equal"] and native_status["native_name_matches_source_consensus"]
            assert all(pet.state[k]==v for k,v in native_status["observed"].items())
            assert pet.state[GRANT_META]["initial_skill_slot_ids"]==native_status["raw_skill_slots"]
            assert tuple(s.template_id for s in pet.skills)==tuple(x for x in native_status["raw_skill_slots"] if x>0)
            w=p["derived_work"]
            assert (pet.state["hp"],pet.state["max_hp"],pet.state["attack"],
                pet.state["defense"],pet.state["quick"])==(
                p["hp"],w["max_hp"],w["attack_power"],w["defence_power"],w["quick"])
            assert pet.state[META]=={"count":0,"owner_key":owner["key"],
                                      "owner_name":owner["name"],"owner_index":owner["index"]}
            assert pet.state[GRANT_META]["fixed_ai_at_grant_return"]==p["fixed_ai_at_grant_return"]
            coordinator.save_game("starter-"+str(i),session)
            resumed=coordinator.continue_game("starter-"+str(i))
            assert resumed.player_state.pets[PetSlot(0)]==pet
            loyalty=read_owned_pet_loyalty(resumed,slot=PetSlot(0),owner=owner,
                effective_charm=50,enemybase_runtime=masters.templates)
            assert loyalty==visible_loyalty(owner_level=1,effective_charm=50,
                pet_level=1,modai=n["modai"],variable_ai=0,owner_valid=True,
                owner_transmigration=0)
            try:
                read_owned_pet_loyalty(resumed,slot=PetSlot(0),owner={**owner,"key":"other"},
                    effective_charm=50,enemybase_runtime=masters.templates)
            except ValueError:
                pass
            else:
                raise AssertionError("wrong owner accepted")
            try:
                bind_starter_owner(resumed.player_state,owner)
            except ValueError:
                pass
            else:
                raise AssertionError("existing pet owner reset accepted")
            if follow_loop:
                from tools.pet_recovered25_starter_follow_loop import exercise_source_actor
                follow_cases.append(exercise_source_actor(coordinator,resumed,owner,masters.templates,loyalty,i))
            cases.append(dict(enemy=enemy,template=n["template"],raw_roll=raw,
                exact_native_numeric_match=True,owner_bound=True,rebirth_count=0,
                hp=pet.state["hp"],grant_fixed_ai=0,current_projected_loyalty=loyalty,
                source_status_matches=True,skill_slots_match=True,
                save_reload=True,wrong_owner_rejected=True,rebinding_rejected=True))
    if follow_loop:
        assert len(follow_cases)==6
        return dict(schema="stoneage.pet.recovered25.source_starter_follow_loop.r1",cases=follow_cases,
            source_birth_status_skill_and_loyalty_checked=True,source_item_identity_from_native_report=True,
            controlled_item_grant_placement_and_static_collision=True,verified_topology_bounds=True,
            original_complete_world_executed=False,official_closures=0,npc_locked=True)
    return dict(schema="stoneage.pet.recovered25.starter_owned_offline.r1",
        native_owned_fields_sha256=sha256((ROOT/"evidence/source-screen/recovered25-starter-owned-fields.json").read_bytes()).hexdigest(),
        cases=cases,numeric_birth_and_owner_projection_verified=True,
        native_source_status_and_skill_slots_verified=True,
        rename_flag_and_startup_next_exp_field_verified=False,
        local_owner_metadata=True,current_loyalty_projection_executed=True,
        original_startup_loyalty_refresh_timing_verified=False,
        candidate_status_defaults_retained=True,commercial_serial_persisted=False,
        full_original_process_started=False,historical_official_deployment_verified=False,
        original_assets_published=False,official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=ArgumentParser();p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    p.add_argument('--follow-loop',action='store_true')
    a=p.parse_args();print(json.dumps(run(a.archive,a.exe,follow_loop=a.follow_loop),sort_keys=True))
