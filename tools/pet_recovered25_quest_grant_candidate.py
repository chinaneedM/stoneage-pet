"""Candidate local post-gate ordinary reward grant using the shared birth path.

Scope is the source-supported GetPet literal1479 -> template718 only.
The caller supplies an explicitly admitted gate and local owner. This
module does not implement quest predicates, item rewards, event mutations,
native post-grant setters, or historical acquisition eligibility.
"""
from argparse import ArgumentParser
from dataclasses import replace
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType

from tools.pet_recovered25_starter_new_game_candidate import (
    SourceStarterMasters, build_level_one_source_pet, evidence,
)
from tools.pet_recovered25_starter_owned import OwnedStarterPlayerFactory
from tools.pet_recovered25_starter_selection import Recovered25StarterSelection, StarterGrantPlan
from tools.pet_recovered25_rebirth_shared_session import META, read_owned_pet_loyalty
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_singleplayer_domain import (PetSlot, PersistentPlayerState, PlayerState,
    InventorySlot, InventoryItem, ItemTemplateId)
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState, load_runtime_bootstrap_file
from tools.stoneage_recovered25_world_profile_adapter import (
    Recovered25WorldProfileAdapter, Recovered25FreshStartFactory,
)
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore

ROOT=Path(__file__).resolve().parents[1]
REWARD_META="recovered25_quest_grant_candidate"
LITERAL=1479
TEMPLATE=718
GATE="ENDEV=4&ENDEV=69&NOWEV=70"
GATE_FLAG_NAMESPACE="recovered25:source-gate-fixture:"
QUEST29_BLOB="97edf42813e4457efcae3f28b58d15dead8aff03"


def load_source_gate_contract():
    """Join existing exact QUEST29 source receipt and active PET graph, not raw dialogue."""
    from hashlib import sha1
    path=ROOT/".shared-governance/research/recovered/STONEAGE-QUEST29-SPIRIT-KING-EVENT69-SOURCE-R1.json"
    raw=path.read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==QUEST29_BLOB
    data=json.loads(raw)
    script,=[x for x in data["source_event_scripts"] if x["path"]=="king/event69_7"]
    graph=evidence("recovered25-helper718-event-prerequisites")
    assert script["sha256"]==graph["reward_script_sha256"]
    target,=[x for x in script["events"] if x["commands"].get("GetPet")==["1479"]]
    assert target["ordinal"]==12 and target["source_type_line"]==112
    assert target["type"]=="ACCEPT" and target["event_no"]==-1
    assert target["condition_literal"]==GATE and target["exact_EventEnd_found"]
    assert target["commands"]=={"GetItem":["19624"],"GetPet":["1479"],"EndSetFlg":["70"]}
    assert graph["reward_instance"]==LITERAL and graph["reward_template"]==TEMPLATE
    assert graph["reward_item"]==19624 and graph["end_flag"]==70
    return target


@lru_cache(maxsize=1)
def load_ordered_source_blocks():
    """Immutable projection of the exact pinned 16-block source receipt."""
    from hashlib import sha1
    raw=(ROOT/".shared-governance/research/recovered/STONEAGE-QUEST29-SPIRIT-KING-EVENT69-SOURCE-R1.json").read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==QUEST29_BLOB
    data=json.loads(raw)
    script,=[x for x in data["source_event_scripts"] if x["path"]=="king/event69_7"]
    assert script["sha256"]==evidence("recovered25-helper718-event-prerequisites")["reward_script_sha256"]
    rows=tuple((x["ordinal"],x["type"],x["event_no"],x["condition_literal"])
               for x in script["events"])
    assert len(rows)==16 and tuple(x[0] for x in rows)==tuple(range(16))
    assert all(x[2]==-1 for x in rows) and all(x["exact_EventEnd_found"] for x in script["events"])
    assert rows[12]==(12,"ACCEPT",-1,GATE)
    load_source_gate_contract()
    return rows


def select_ordered_source_block(end_flags,now_flags,carried_item_ids):
    """First matching source projection, using the accepted descendant condition model.

    All 16 blocks have EventNo -1. This model does not execute original
    EventFile work fields, dialogue, native item accessors or side effects.
    """
    from tools.stoneage_exchangeman_condition_model import ExchangeState,ItemState,evaluate_event_expression
    state=ExchangeState(end_flags=frozenset(end_flags),now_flags=frozenset(now_flags),
                        items=tuple(ItemState(item_id=int(x)) for x in carried_item_ids))
    for ordinal,kind,event_no,expression in load_ordered_source_blocks():
        branch=evaluate_event_expression(expression,state)
        if branch!=-1:
            return ordinal,kind,branch
    return None


def read_ordered_fixture_flags(session):
    end_flags=set();now_flags=set()
    for token in session.world_flags:
        if not token.startswith(GATE_FLAG_NAMESPACE):
            continue
        kind,sep,flag=token[len(GATE_FLAG_NAMESPACE):].partition(":")
        if not sep or kind not in ("ENDEV","NOWEV") or flag not in ("4","69","70","71","72","180"):
            raise ValueError("invalid ordered gate fixture flag")
        (end_flags if kind=="ENDEV" else now_flags).add(int(flag))
    return end_flags,now_flags


def apply_ordered_source_gate_candidate(session,*,masters,owner,roll_factory):
    """Local source-order admission, not original NPC selection or event mutation."""
    end_flags,now_flags=read_ordered_fixture_flags(session)
    carried=[x.template_id.value for slot,x in session.player_state.inventory.items()
             if 5<=slot.value<=19]
    if select_ordered_source_block(end_flags,now_flags,carried)!=(12,"ACCEPT",1):
        raise ValueError("ordered source reward block not selected")
    return apply_candidate(session,masters=masters,literal=LITERAL,owner=owner,
                           gate_admitted=True,roll_factory=roll_factory,source_status_aware=True)


def verify_completion_source(quest_file):
    """Read the exact preserved source block, export numeric fields and key names only."""
    from tools.pet_recovered25_helper_npc_source_audit import QUEST_SHA,FIELD
    raw=quest_file.read_bytes()
    assert sha256(raw).hexdigest()==QUEST_SHA
    lines=raw.splitlines()
    keys={}
    starts=[i for i,line in enumerate(lines) if line.startswith(b"TYPE:")]
    assert len(starts)==16 and starts[12]==111
    start=starts[12]
    while start>0 and not lines[start].startswith(b"EventNo:"):
        start-=1
    assert lines[start].strip()==b"EventNo:-1"
    end=next(i for i in range(starts[12]+1,starts[13]) if lines[i].strip()==b"EventEnd")
    keys={}
    key_rows=[]
    for i in range(start,end+1):
        m=FIELD.fullmatch(lines[i])
        if m:
            key=m[1].decode("ascii").lower()
            keys[key]=m[2].strip()
            key_rows.append(dict(key=key,line=i+1,value_sha256=sha256(m[2].strip()).hexdigest(),value_bytes=len(m[2].strip())))
    print("completion-source-witness "+json.dumps(dict(start_line=start+1,end_line=end+1,key_rows=key_rows),sort_keys=True),flush=True,file=__import__("sys").stderr)
    assert keys["type"]==b"ACCEPT" and keys["event"]==GATE.encode("ascii")
    assert keys["getpet"]==b"1479" and keys["getitem"]==b"19624" and keys["endsetflg"]==b"70"
    # Existing fixed-descendant model uses substring lookup, not exact field equality.
    # Keep source bytes ephemeral via reversible Latin-1 decoding.
    from tools.stoneage_exchangeman_condition_model import get_arg_field
    assert "thanksmsg" not in keys and all(keys.get("thanksmsg"+str(i)) for i in (1,2,3))
    merged=b"|".join(lines[start:end]).decode("latin-1")
    value=get_arg_field(merged,"ThanksMsg")
    assert value is not None and value.encode("latin-1")==keys["thanksmsg1"].split(b":")[0]
    return dict(source_sha256=QUEST_SHA,source_block_lines=[start+1,end+1],
                exact_thanksmsg_key_present=False,numbered_thanksmsg_keys=[1,2,3],
                thanksmsg_substring_lookup_model_verified=True,matched_numbered_key=1,
                matched_value_sha256=sha256(value.encode("latin-1")).hexdigest(),
                original_native_field_lookup_verified=False,prior_failed_runs=[48066734380,48067501967],
                numeric_commands={"GetPet":1479,"GetItem":19624,"EndSetFlg":70})


def apply_completion_candidate(session,*,masters,owner,roll_factory,item_outcome,source_witness,accept_mode):
    """Controlled local completion after selected ACCEPT.

    Reuse actual local source pet creation and the shared mutation model.
    Item insertion is an explicitly controlled identity-only fixture, not
    original item allocation. An outer native MsgDisp confirmation remains
    required before promoting these semantics to the original engine.
    """
    from tools.stoneage_exchangeman_mutation_model import apply_flag_mutations,item_capacity_projection
    assert source_witness["thanksmsg_substring_lookup_model_verified"] and source_witness["numeric_commands"]=={"GetPet":1479,"GetItem":19624,"EndSetFlg":70}
    assert accept_mode in (0,1)
    end_flags,now_flags=read_ordered_fixture_flags(session)
    inv=session.player_state.inventory
    carried=tuple(inv[InventorySlot(i)].template_id.value if InventorySlot(i) in inv else None for i in range(5,20))
    if select_ordered_source_block(end_flags,now_flags,[x for x in carried if x is not None])!=(12,"ACCEPT",1):
        raise ValueError("ordered source reward block not selected")
    capacity=item_capacity_projection("GetItem:19624|",mode=accept_mode,event_branch_index=1,carried_item_ids=carried)
    if not capacity.allowed:
        raise ValueError("source reward capacity refused")
    after,pet=apply_ordered_source_gate_candidate(session,masters=masters,owner=owner,roll_factory=roll_factory)
    inventory=dict(after.player_state.inventory)
    slot=next((InventorySlot(i) for i in range(5,20) if InventorySlot(i) not in inventory),None)
    created=False
    if item_outcome and slot is not None:
        inventory[slot]=InventoryItem(slot,ItemTemplateId(19624),MappingProxyType({"controlled_identity_only":True}))
        created=True
    flags=apply_flag_mutations(now_flags=now_flags,end_flags=end_flags,event_no=-1,end_set=(70,))
    assert flags["trace"]==(("set_end",70),)
    stable=frozenset(x for x in after.world_flags if not x.startswith(GATE_FLAG_NAMESPACE))
    after=replace(after,player_state=replace(after.player_state,inventory=inventory),
                  world_flags=stable|fixture_flags(flags["end_flags"],flags["now_flags"]))
    return after,pet,created,flags["trace"]


def fixture_flags(end_flags,now_flags):
    return frozenset(GATE_FLAG_NAMESPACE+kind+":"+str(flag)
                     for kind,flags in (("ENDEV",end_flags),("NOWEV",now_flags)) for flag in flags)


def apply_source_gate_candidate(session,*,masters,owner,roll_factory,contract):
    """Local isolated reward-block admission only; no NPC selection or flag/item effects.

    The namespace is explicitly a controlled persistence fixture, not an original
    wire/save format or a generic new quest design. No caller-supplied gate bool.
    """
    from tools.stoneage_exchangeman_condition_model import ExchangeState,evaluate_event_expression
    if contract!=load_source_gate_contract():
        raise ValueError("source gate contract mismatch")
    end_flags=set();now_flags=set()
    for token in session.world_flags:
        if not token.startswith(GATE_FLAG_NAMESPACE):
            continue
        kind,sep,flag=token[len(GATE_FLAG_NAMESPACE):].partition(":")
        if not sep or kind not in ("ENDEV","NOWEV") or flag not in ("4","69","70"):
            raise ValueError("invalid controlled gate fixture flag")
        (end_flags if kind=="ENDEV" else now_flags).add(int(flag))
    branch=evaluate_event_expression(contract["condition_literal"],
              ExchangeState(end_flags=frozenset(end_flags),now_flags=frozenset(now_flags)))
    if branch!=1:
        raise ValueError("source reward block predicate not admitted")
    return apply_candidate(session,masters=masters,literal=LITERAL,owner=owner,
                           gate_admitted=True,roll_factory=roll_factory,source_status_aware=True)


def apply_candidate(session, *, masters, literal, owner, gate_admitted, roll_factory,
                    source_status_aware=False):
    """Use a free slot and explicit source rolls; never mutate input state.

    Rejection before calling the roll factory is a deliberate local invariant,
    not a claim about native RNG timing.
    """
    if not isinstance(session,LocalRuntimeSessionState) or session.world_profile!="recovered25":
        raise ValueError("recovered25 local session required")
    if gate_admitted is not True:
        raise ValueError("explicit candidate gate admission required")
    if type(literal) is not int or literal!=LITERAL:
        raise ValueError("outside source-qualified single-literal reward")
    if (set(owner)!={"index","key","name"} or type(owner["index"]) is not int
        or owner["index"]<0 or any(not isinstance(owner[k],str) or not owner[k] for k in ("key","name"))):
        raise ValueError("explicit local owner required")
    state=session.player_state
    if state.character is None or state.character.fields.get("name")!=owner["name"]:
        raise ValueError("local owner name mismatch")
    for slot,pet in state.pets.items():
        if pet.slot!=slot:
            raise ValueError("inconsistent roster slot")
        meta=pet.state.get(META)
        if not isinstance(meta,dict) or any(meta.get("owner_"+key)!=owner[key]
                                             for key in ("index","key","name")):
            raise ValueError("roster owner identity mismatch")
    available=next((i for i in range(5) if PetSlot(i) not in state.pets),None)
    if available is None:
        raise ValueError("roster full")
    idx=masters.lookup(literal)
    plan=StarterGrantPlan(available,literal,idx)
    template=masters.resolve(plan)
    if template is None or template.tempno!=TEMPLATE:
        raise ValueError("source template identity drift")
    if type(source_status_aware) is not bool:
        raise ValueError("explicit status mode required")
    source_status=masters.initial_status_by_template.get(TEMPLATE) if source_status_aware else None
    if source_status_aware and source_status is None:
        raise ValueError("missing exact reward source status")
    pet=build_level_one_source_pet(masters,plan,roll_factory(plan))
    fields=dict(pet.state)
    if source_status_aware:
        fields.update(source_status)
    fields[META]=dict(count=0,owner_key=owner["key"],owner_name=owner["name"],owner_index=owner["index"])
    fields[REWARD_META]=dict(instance=literal,template=TEMPLATE,
        source_path="king/event69_7",source_line=120,gate_admission_controlled=True,
        original_grant_execution_verified=False,initial_status_candidate=True)
    if source_status_aware:
        fields[REWARD_META].update(source_initial_status_loaded=True,
            initial_skill_slot_ids=list(template.skill_slot_ids))
    pet=replace(pet,state=MappingProxyType(fields))
    return replace(session,player_state=replace(state,pets={**state.pets,pet.slot:pet})),pet


def run(archive,exe,*,source_status_aware=False,source_gate_aware=False,ordered_source_gate=False,completion_quest_file=None,reward_follow=False):
    if reward_follow and completion_quest_file is None:
        raise ValueError('reward follow requires the exact completion quest source')
    if source_gate_aware or ordered_source_gate or completion_quest_file is not None:
        source_status_aware=True
    audit=evidence("recovered25-helper-npc-source-audit")
    q=audit["quest718"]
    assert (q["instance"],q["template"],q["physical_line"])==(LITERAL,TEMPLATE,120)
    masters=SourceStarterMasters.load(archive,exe,
        additional_status_templates=(TEMPLATE,) if source_status_aware else ())
    if source_status_aware:
        witness=evidence("recovered25-native-quest-grant-return")
        assert witness["literal"]==LITERAL and witness["template"]==TEMPLATE
        native_cases=witness["cases"]
        assert len(native_cases)==2
        for case in native_cases:
            status=case["status_projection"]
            assert dict(masters.initial_status_by_template[TEMPLATE])==status["source_expected"]
            assert all(status["source_equal"].values()) and status["skill_slots_exact_equal"]
    profile=load_runtime_bootstrap_file(ROOT/".shared-governance/game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    world=Recovered25WorldProfileAdapter.from_repository(profile)
    owner=dict(index=1,key="local-test-key",name="local-test")
    rolls=EnemyBirthRolls(1,(0,0,0,0),(2,)*10)
    def base(_):
        return PersistentPlayerState(character=PlayerState(MappingProxyType(dict(
            name=owner["name"],level=1,exp=0,max_exp=masters.exp.threshold(1),
            hp=40,max_hp=40,attack=10,defense=10,quick=10,mp=0,max_mp=0,
            transmigrations=0,charm=50))))
    factory=OwnedStarterPlayerFactory(masters,Recovered25StarterSelection(),base,
                                    lambda _:rolls,lambda _:dict(owner))
    with TemporaryDirectory() as tmp:
        stack=Recovered25LocalRuntimeStack(profile=profile,world_adapter=world,
            region_provider=None,transition_resolver=None,transition_evaluator=None,
            fresh_start_factory=Recovered25FreshStartFactory(world,factory),
            enemybase_runtime=masters.templates,exp_runtime=masters.exp)
        coordinator=LocalRuntimeSessionCoordinator(stack,LocalFilesystemPersistenceStore(Path(tmp)))
        initial=coordinator.new_game(1)
        starter=initial.player_state.pets[PetSlot(0)]
        calls=[]
        def roll(plan):
            calls.append(plan.slot)
            return rolls
        if completion_quest_file is not None:
            witness=verify_completion_source(completion_quest_file)
            stable=initial.world_flags|frozenset({"unrelated-local-flag"})
            ready=replace(initial,world_flags=stable|fixture_flags({4,69},{70}))
            if reward_follow:
                from tools.pet_recovered25_quest_reward_follow import exercise
                return exercise(coordinator,ready,masters,owner,roll,witness,starter,calls)
            cases=[]
            for mode,requested,full in ((m,r,f) for m in (0,1) for r,f in ((True,False),(False,False),(True,True))):
                inventory=dict(ready.player_state.inventory)
                if full:
                    for i in range(5,20):
                        slot=InventorySlot(i)
                        inventory[slot]=InventoryItem(slot,ItemTemplateId(19625),MappingProxyType({"controlled_identity_only":True}))
                before=replace(ready,player_state=replace(ready.player_state,inventory=inventory))
                n=len(calls)
                try:
                    after,pet,created,trace=apply_completion_candidate(before,masters=masters,owner=owner,roll_factory=roll,
                                                                        item_outcome=requested,source_witness=witness,accept_mode=mode)
                except ValueError as exc:
                    assert mode==0 and full and str(exc)=="source reward capacity refused" and len(calls)==n
                    assert read_ordered_fixture_flags(before)==({4,69},{70})
                    cases.append(dict(accept_mode=mode,item_allocator_fixture=requested,full_inventory_fixture=full,
                                      reward_created=False,capacity_refused_before_rng=True,end70_set=False,now70_retained=True))
                    continue
                assert calls[n:]==[1] and pet.template_id.value==718 and created==(requested and not full)
                assert read_ordered_fixture_flags(after)==({4,69,70},{70})
                assert after.player_state.pets[PetSlot(0)]==starter
                assert len(after.player_state.inventory)==len(inventory)+int(created)
                assert all(after.player_state.inventory[k]==v for k,v in inventory.items())
                assert stable.issubset(after.world_flags)
                coordinator.save_game("completed-source-reward",after)
                resumed=coordinator.continue_game("completed-source-reward")
                assert resumed==after
                n=len(calls)
                try:
                    apply_completion_candidate(resumed,masters=masters,owner=owner,roll_factory=roll,
                                               item_outcome=True,source_witness=witness,accept_mode=mode)
                except ValueError as exc:
                    assert str(exc)=="ordered source reward block not selected" and len(calls)==n
                else:raise AssertionError("completed reward repeated")
                cases.append(dict(accept_mode=mode,item_allocator_fixture=requested,full_inventory_fixture=full,
                                  reward_created=True,controlled_item_identity_inserted=created,
                                  end70_set=True,now70_retained=True,flag_trace=list(trace),
                                  save_reload_equal=True,repeated_reward_rejected_before_rng=True))
            full=ready
            for slot in (1,2,3,4):
                full,added=apply_ordered_source_gate_candidate(full,masters=masters,owner=owner,roll_factory=roll)
                assert added.slot==PetSlot(slot)
            n=len(calls)
            try:
                apply_completion_candidate(full,masters=masters,owner=owner,roll_factory=roll,item_outcome=True,source_witness=witness,accept_mode=1)
            except ValueError as exc:
                assert str(exc)=="roster full" and len(calls)==n
                assert read_ordered_fixture_flags(full)==({4,69},{70})
            else:raise AssertionError("full roster admitted")
            assert len(cases)==6 and sum(x["reward_created"] for x in cases)==5
            return dict(schema="stoneage.pet.recovered25.quest_reward_completion_candidate.r2",
                source_witness=witness,cases=cases,full_roster_refusal_before_rng_and_end_set=True,
                actual_accept_callback_mode_verified=False,mode0_capacity_gate_reused=True,mode1_capacity_bypass_reused=True,
                source_model_only=True,controlled_item_identity_only=True,original_outer_msgdisp_verified=False,
                original_item_allocation_verified=False,full_quest_execution_verified=False,
                historical_official_deployment_verified=False,official_closures=0,npc_locked=True)
        if ordered_source_gate:
            import itertools
            stable=initial.world_flags|frozenset({"unrelated-local-flag"})
            rows=load_ordered_source_blocks()
            cases=[]
            for bits in itertools.product((False,True),repeat=5):
                ends={f for f,b in zip((4,69,70),bits[:3]) if b}
                nows={70} if bits[3] else set()
                inventory=dict(initial.player_state.inventory)
                if bits[4]:
                    slot=InventorySlot(5)
                    inventory[slot]=InventoryItem(slot,ItemTemplateId(19624),MappingProxyType({"controlled_identity_only":True}))
                state=replace(initial,world_flags=stable|fixture_flags(ends,nows),
                              player_state=replace(initial.player_state,inventory=inventory))
                coordinator.save_game("ordered-source-gate-before",state)
                before=coordinator.continue_game("ordered-source-gate-before")
                assert before==state
                selected=select_ordered_source_block(ends,nows,[19624] if bits[4] else [])
                expected=bits[0] and bits[1] and not bits[2] and bits[3]
                assert (selected==(12,"ACCEPT",1))==expected,(bits,selected)
                count=len(calls)
                try:
                    after,pet=apply_ordered_source_gate_candidate(before,masters=masters,owner=owner,roll_factory=roll)
                except ValueError as exc:
                    assert not expected and str(exc)=="ordered source reward block not selected"
                    assert before==state and len(calls)==count and len(before.player_state.pets)==1
                    cases.append(dict(bits=list(bits),selected=selected,granted=False,rng_called=False))
                else:
                    assert expected and calls[count:]==[1] and pet.template_id.value==718
                    assert after.player_state.inventory==state.player_state.inventory and after.world_flags==state.world_flags
                    assert after.player_state.pets[PetSlot(0)]==starter
                    coordinator.save_game("ordered-source-gate-after",after)
                    assert coordinator.continue_game("ordered-source-gate-after")==after
                    cases.append(dict(bits=list(bits),selected=selected,granted=True,rng_called=True))
            assert len(cases)==32 and sum(x["granted"] for x in cases)==2 and calls==[1,1]
            shadowed=[x for x in cases if x["bits"][0] and x["bits"][1] and x["bits"][2] and x["bits"][3]]
            assert len(shadowed)==2 and all(x["selected"][0]<12 and not x["granted"] for x in shadowed)
            return dict(schema="stoneage.pet.recovered25.quest_reward_ordered_source_gate.r1",
                source_quest29_git_blob=QUEST29_BLOB,source_script="king/event69_7",source_block_count=len(rows),
                bit_order=["ENDEV4","ENDEV69","ENDEV70","NOWEV70","carried19624"],cases=cases,
                selected_reward_cases=2,rejected_cases=30,completed_event_shadows_reward_cases=shadowed,
                all_rejections_before_rng=True,fixture_save_reload_verified=True,source_model_only=True,
                original_npc_block_selection_verified=False,original_item_event_effects_executed=False,
                full_quest_execution_verified=False,historical_official_deployment_verified=False,official_closures=0,npc_locked=True)
        if source_gate_aware:
            import itertools
            contract=load_source_gate_contract()
            truth=[]
            stable=initial.world_flags|frozenset({"unrelated-local-flag"})
            for bits in itertools.product((False,True),repeat=3):
                ends={f for f,b in zip((4,69),bits[:2]) if b}
                nows={70} if bits[2] else set()
                state=replace(initial,world_flags=stable|fixture_flags(ends,nows))
                coordinator.save_game("source-gate-fixture",state)
                before=coordinator.continue_game("source-gate-fixture")
                assert before==state
                n=len(calls)
                try:
                    after,pet=apply_source_gate_candidate(before,masters=masters,owner=owner,roll_factory=roll,contract=contract)
                except ValueError as e:
                    assert not all(bits) and str(e)=="source reward block predicate not admitted"
                    assert len(calls)==n and before==state and len(before.player_state.pets)==1
                    truth.append(dict(bits=list(bits),admitted=False,roll_factory_called=False))
                else:
                    assert all(bits) and calls[n:]==[1]
                    assert pet.template_id.value==718 and pet.variant_id.value==1479
                    assert pet.state["hp"]==37 and pet.state["level"]==1
                    assert after.player_state.pets[PetSlot(0)]==starter
                    assert after.world_flags==state.world_flags and after.player_state.inventory==state.player_state.inventory
                    assert after.player_state.character==state.player_state.character
                    coordinator.save_game("source-gate-grant",after)
                    assert coordinator.continue_game("source-gate-grant")==after
                    truth.append(dict(bits=list(bits),admitted=True,roll_factory_called=True,slot=pet.slot.value))
            assert sum(x["admitted"] for x in truth)==1 and calls==[1]
            return dict(schema="stoneage.pet.recovered25.quest_reward_source_gate_candidate.r1",
                source_quest29_git_blob=QUEST29_BLOB,source_script="king/event69_7",source_block_ordinal=contract["ordinal"],
                source_type=contract["type"],source_event_no=contract["event_no"],source_gate=GATE,
                source_reward_instance=LITERAL,source_reward_template=TEMPLATE,source_item=19624,source_end_flag=70,
                truth_table=truth,all_seven_negative_cases_rejected_before_rng=True,
                source_status_reward_granted=True,fixture_flag_persistence_verified=True,
                unrelated_flags_and_starter_preserved=True,source_model_only=True,
                original_native_compound_parser_verified=False,original_npc_block_selection_verified=False,
                original_item_event_effects_executed=False,full_quest_execution_verified=False,
                historical_official_deployment_verified=False,official_closures=0,npc_locked=True)
        def apply(current,**changes):
            return apply_candidate(current,**dict(
                dict(masters=masters,literal=LITERAL,owner=owner,gate_admitted=True,
                    roll_factory=roll,source_status_aware=source_status_aware),**changes))
        rejects=[]
        def reject(current,label,**changes):
            n=len(calls)
            try:
                apply(current,**changes)
            except ValueError as error:
                rejects.append(dict(case=label,message=str(error)))
            else:
                raise AssertionError("unadmitted candidate grant accepted")
            assert len(calls)==n
        reject(initial,"gate_not_admitted",gate_admitted=False)
        reject(initial,"wrong_literal",literal=2547)
        reject(initial,"unknown_literal",literal=999999)
        reject(initial,"wrong_owner",owner={**owner,"key":"other"})
        after,pet=apply(initial)
        assert len(initial.player_state.pets)==1 and initial.player_state.pets[PetSlot(0)]==starter
        assert after.player_state.pets[PetSlot(0)]==starter and pet.slot==PetSlot(1)
        assert after.player_state.character==initial.player_state.character
        assert after.player_state.inventory==initial.player_state.inventory
        assert after.player_state.default_pet_slot==initial.player_state.default_pet_slot
        assert after.player_position==initial.player_position and after.world_flags==initial.world_flags
        assert pet.state["level"]==1 and pet.state["exp"]==0
        assert pet.state["hp"]==pet.state["max_hp"]
        assert tuple(s.template_id for s in pet.skills)==masters.templates.templates[TEMPLATE].skill_ids
        coordinator.save_game("quest-grant-candidate",after)
        resumed=coordinator.continue_game("quest-grant-candidate")
        assert resumed==after
        loyalty=read_owned_pet_loyalty(resumed,slot=pet.slot,owner=owner,effective_charm=50,
                                       enemybase_runtime=masters.templates)
        if source_status_aware:
            for case in native_cases:
                status=case["status_projection"]
                assert all(pet.state[key]==value for key,value in status["observed"].items())
                assert pet.state[REWARD_META]["initial_skill_slot_ids"]==status["raw_skill_slots"]
            assert loyalty==55  # controlled owner; formula read from persistent state
            # A changed effective charm must change the live result, not replay a cached 55.
            assert read_owned_pet_loyalty(resumed,slot=pet.slot,owner=owner,effective_charm=0,
                                          enemybase_runtime=masters.templates)==0
            assert resumed.player_state.pets[pet.slot].state==pet.state
        # Controlled repeated grants are only a full-roster test, NOT a claim
        # the original task can be repeated or rewards multiple copies.
        full=resumed
        for slot in (2,3,4):
            full,added=apply(full)
            assert added.slot==PetSlot(slot)
        reject(full,"full_roster")
        assert calls==[1,2,3,4]
        assert full.player_state.pets[PetSlot(0)]==starter
        # Verify first-free behavior even when earlier and later slots exist.
        gap=replace(full,player_state=replace(full.player_state,pets={
            k:v for k,v in full.player_state.pets.items() if k!=PetSlot(2)}))
        filled,added=apply(gap)
        assert added.slot==PetSlot(2) and all(filled.player_state.pets[k]==v for k,v in gap.player_state.pets.items())
        assert calls==[1,2,3,4,2]
        report=dict(schema="stoneage.pet.recovered25.quest_grant_candidate.r1",
            instance=LITERAL,template=TEMPLATE,source_path=q["path"],source_line=q["physical_line"],
            allocated_slot=pet.slot.value,level=pet.state["level"],hp=pet.state["hp"],
            max_exp=pet.state["max_exp"],skill_ids=[s.template_id for s in pet.skills],
            pet_rank=pet.growth.pet_rank,alloc_point=pet.growth.alloc_point,
            current_projected_loyalty=loyalty,starter_unchanged=True,player_inventory_flags_unchanged=True,
            both_pets_save_reload=True,first_free_gap_verified=True,rejections=rejects,
            rejected_before_roll_factory=True,common_birth_path=True,controlled_gate_admission=True,
            repeated_grant_only_roster_fixture=True,original_getpet_execution_verified=False,
            original_event_item_effects_verified=False,full_quest_completion_verified=False,
            historical_official_deployment_verified=False,official_closures=0,npc_locked=True)
        if source_status_aware:
            report.update(schema="stoneage.pet.recovered25.quest_grant_source_status.r1",
                source_status_native_return_match=True,
                source_status=dict(masters.initial_status_by_template[TEMPLATE]),
                initial_skill_slot_ids=pet.state[REWARD_META]["initial_skill_slot_ids"],
                live_loyalty_changed_with_effective_charm=True,
                rename_flag_and_next_exp_field_verified=False,
                original_status_notice_executed=False)
        return report


if __name__=="__main__":
    p=ArgumentParser()
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--source-status",action="store_true")
    p.add_argument("--source-gate",action="store_true")
    p.add_argument("--ordered-source-gate",action="store_true")
    p.add_argument("--completion-quest-file",type=Path)
    p.add_argument("--reward-follow",action="store_true")
    a=p.parse_args()
    print(json.dumps(run(a.archive,a.exe,source_status_aware=a.source_status,source_gate_aware=a.source_gate,ordered_source_gate=a.ordered_source_gate,completion_quest_file=a.completion_quest_file,reward_follow=a.reward_follow),sort_keys=True))
