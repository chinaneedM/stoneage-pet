"""Transfer the actual native wild creator record into native capture.

Two bounded CPU contexts, one authenticated original image. Copy the complete
creator record in memory, preserving all fields except explicit battle injury
HP. Native capture starts at function entry; roster/owner/battle state is a
controlled fixture. Never emit the raw character record or original assets.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from tools import stoneage_capture_roster_source as cap
from tools import stoneage_world37_capture_tail_source as full
from tools.pet_recovered25_wild_birth_replay import (
    CREATOR, END, FIELDS, replay, symbols,
)
from tools.pet_recovered25_wild_creation_return import CompleteCreation

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"evidence/source-screen/recovered25-wild-creation-return.json"
SOURCE_SHA="7ee419e495cd7f7dab73a41da7f01b5250f6eb9d59d6d14a5ab5af9f5384501d"
HOLES=[3,4,-1,6,-1]
FULL=[3,4,5,6,7]
PRESENT=[3,4,6]
VARIABLE_AI_START, VARIABLE_AI_END = 0x434f40, 0x434fb0
VARIABLE_AI_SHA = "a977d4c61afa57c276be8c01c46b40334796e5bacfe3244d109d88e501eebb6a"
VARIABLE_AI_RETURN = 0x538688
SCORE_ENTRY = 0x5389ca


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fields(raw):
    result={name:struct.unpack_from("<i",raw,4+key*4)[0] for name,key in FIELDS.items()}
    result["allocpoint"] &= 0xffffffff
    return result


class Transfer(full.Tail):
    def __init__(self,raw,injured_hp,owner_level):
        key=fields(raw)["template"]
        super().__init__(key,{},from_entry=True)
        self.code += ((VARIABLE_AI_START, VARIABLE_AI_END),)
        self.wild_items=[]
        self.raw=raw
        self.injured_hp=injured_hp
        self.owner_level=owner_level
        self.transfer_record=None
        self.entry_work=None
        self.variable_ai_updates=[]

    def initialize(self,cpu):
        super().initialize(cpu)
        self.put(full.int_field(cap.ACTOR, 8), self.owner_level)
        address=full.char(cap.WILD)
        if len(self.raw)!=cap.CHAR_STRIDE:
            raise ValueError("complete native source record required")
        cpu.mem_write(address,self.raw)
        transferred=bytes(cpu.mem_read(address,cap.CHAR_STRIDE))
        if transferred!=self.raw:
            raise AssertionError("full native record transfer differs")
        # Explicitly model battle damage, not a replacement birth record.
        max_hp=self.get(address+cap.WORK_OFFSET+13*4)[0]
        old_hp=self.get(address+4+10*4)[0]
        if not 0<self.injured_hp<=old_hp==max_hp:
            raise ValueError("invalid injury overlay")
        self.put(address+4+10*4,self.injured_hp)
        expected=bytearray(transferred)
        struct.pack_into("<i",expected,4+10*4,self.injured_hp)
        self.transfer_record=bytes(cpu.mem_read(address,cap.CHAR_STRIDE))
        if self.transfer_record!=expected or fields(self.transfer_record)!=fields(self.raw):
            raise AssertionError("overlay changed fields other than HP")
        self.entry_work={name:self.get(address+cap.WORK_OFFSET+4*k)[0]
                         for name,k in {"max_hp":13,"quick":17,"capture_default":78,
                                        "pet_flag":83,"tactics":84}.items()}
        self.before=self.snapshot()
        if self.writes:
            raise AssertionError("guest write trace contaminated during initialization")

    def observe(self, address):
        super().observe(address)
        if address == VARIABLE_AI_START:
            from unicorn.x86_const import UC_X86_REG_ESP

            stack = self.cpu.reg_read(UC_X86_REG_ESP)
            return_address, character, delta = self.get(stack, 3)
            if return_address != VARIABLE_AI_RETURN or character not in range(cap.PET_START, cap.PET_END):
                raise ValueError("unexpected capture loyalty update target or caller")
            field_address = full.int_field(character, FIELDS["variable_ai"])
            self.variable_ai_updates.append({
                "character": character, "delta": delta, "before": self.get(field_address)[0],
            })
        if address == VARIABLE_AI_RETURN:
            if not self.variable_ai_updates or "after" in self.variable_ai_updates[-1]:
                raise ValueError("native loyalty helper returned without a captured call")
            update = self.variable_ai_updates[-1]
            update["after"] = self.get(full.int_field(update["character"], FIELDS["variable_ai"]))[0]


def derive(archive,exe):
    raw=exe.read_bytes()
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS|full.SYMBOLS|{
        "_ENEMY_createEnemy":CREATOR, "_CHAR_PetAddVariableAi":VARIABLE_AI_START,
    })
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    if sha(take(CREATOR,END-CREATOR))!="272ea96beb6b4209879d853a08d75d1331726c501dff585b2d858c1e7579dc0b":
        raise ValueError("creator source differs")
    if sha(take(VARIABLE_AI_START, VARIABLE_AI_END - VARIABLE_AI_START)) != VARIABLE_AI_SHA:
        raise ValueError("native variable loyalty helper differs")
    source=SOURCE.read_bytes()
    if sha(source)!=SOURCE_SHA:
        raise ValueError("accepted complete creator receipt differs")
    prior=json.loads(source)
    condition=json.loads(full.R2B.read_bytes())["original_condition_table"]
    if sha(take(full.TABLE,full.TABLE_SIZE))!=condition["raw_table_sha256"]:
        raise ValueError("capture requirement table differs")
    if 88 in {row["char_int_key_53_value"] for row in condition["rows"]}:
        raise ValueError("fixture key now has capture requirements")
    globals_=symbols(raw)
    results=[]
    # name, creator case, roster, pool, owner level, modifier, result, loyalty delta
    configs=(
        ("capturable_get17", 1, HOLES, PRESENT, 35, 1, True, -4000),
        ("capturable_get55", 4, HOLES, PRESENT, 35, 1, True, -4000),
        ("equal_owner_level", 1, HOLES, PRESENT, 1, 1, True, -4000),
        ("uncapturable_get100", 2, HOLES, PRESENT, 35, 1, False, None),
        ("full_roster", 4, FULL, FULL, 35, 1, False, None),
        ("score_rejection", 1, HOLES, PRESENT, 35, -100, False, None),
    )
    for name,i,slots,pool,owner_level,modifier,expected_success,expected_delta in configs:
        expected=prior["cases"][i]
        old=expected["creation"]["full_return"]
        creator=CompleteCreation(take,expected["creation"]["occupied_other_slots"],old["master_inputs"])
        birth=replay(raw,globals_,expected["inputs"],continuation=creator)
        if json.loads(json.dumps(birth))!={k:v for k,v in expected.items() if k!="prior_case"}:
            raise AssertionError("accepted creator observation changed")
        source_record=bytes(creator.cpu.mem_read(creator.record(creator.index),cap.CHAR_STRIDE))
        if fields(source_record)!=expected["native"]:
            raise AssertionError("actual source record does not match accepted birth fields")
        observer=Transfer(source_record,1,owner_level)
        trace=cap.replay(take,slots,pool,modifier=modifier,level=expected["native"]["level"],
                         hp_mp=(expected["creation"]["hp"],0),tail=observer)
        if observer.requirement_return!=1:
            raise AssertionError("synthetic ordinary target unexpectedly has required items")
        print(json.dumps({
            "case": name, "flag": trace["result_flag"], "score": trace["score"], "roll": trace["roll"],
            "created": trace["created_character"], "variable_ai_updates": observer.variable_ai_updates,
        }, sort_keys=True), file=sys.stderr)
        if bool(trace["result_flag"])!=expected_success:
            raise AssertionError(f"capture outcome {name}: {trace['result_flag']} != {expected_success}")
        if [update["delta"] for update in observer.variable_ai_updates] != (
                [] if expected_delta is None else [expected_delta]):
            raise AssertionError(f"unexpected loyalty update calls in {name}")
        score_compared = SCORE_ENTRY in trace["tail"]["entry_milestones"]
        if score_compared != (name != "uncapturable_get100"):
            raise AssertionError(f"unexpected path to capture score in {name}")
        if score_compared and (trace["roll"] < trace["score"]) != (name != "score_rejection"):
            raise AssertionError(f"unexpected capture comparison in {name}")
        created=trace["created_character"]
        after_wild=bytes(observer.cpu.mem_read(full.char(cap.WILD),cap.CHAR_STRIDE))
        if expected_success:
            if not cap.PET_START<=created<cap.PET_END:
                raise AssertionError("no captured pet in owned partition")
            owned=bytes(observer.cpu.mem_read(full.char(created),cap.CHAR_STRIDE))
            source_fields = fields(source_record)
            expected_owned = dict(source_fields)
            for update in observer.variable_ai_updates:
                if (update["character"] != created or update["before"] != expected_owned["variable_ai"]
                        or update["after"] != update["before"] + update["delta"]):
                    raise AssertionError(f"unexpected native capture loyalty transition {name}: {update}")
                expected_owned["variable_ai"] = update["after"]
            if fields(owned)!=expected_owned:
                raise AssertionError(f"native capture changed unaccounted birth fields {name}: {fields(owned)} vs {expected_owned}")
            if trace["pet"]["owner_work_83"]!=cap.ACTOR or trace["pet"]["type"]!=3:
                raise AssertionError("owned record not bound to actor")
            if trace["roster_after"]!=[3,4,created,6,-1] or observer.get(full.char(cap.WILD))[0]!=0:
                raise AssertionError("capture roster/old wild record state differs")
            owned_result={"index":created,"birth_fields":fields(owned),
                          "owner_index":trace["pet"]["owner_work_83"],
                          "roster":trace["roster_after"],
                          "fixed_ai":observer.get(full.char(created)+cap.WORK_OFFSET+36*4)[0]}
        else:
            if (created!=-1 or trace["roster_after"]!=slots or after_wild!=observer.transfer_record
                    or observer.variable_ai_updates):
                raise AssertionError("failed capture changed source or owner roster")
            owned_result=None
        results.append({"case":name,"prior_case":expected["prior_case"],
                        "native_source_sha256":sha(source_record),
                        "transfer_sha256":sha(observer.transfer_record),
                        "record_bytes":len(source_record),
                        "battle_overlay":{"hp_before":expected["creation"]["hp"],"hp_after":1},
                        "source_fields":fields(source_record),"entry_work":observer.entry_work,
                        "owner_level":owner_level,"capture_modifier":modifier,
                        "capture_comparison":{"score":trace["score"],"roll":trace["roll"]} if score_compared else None,
                        "result":bool(trace["result_flag"]),"owned":owned_result,
                        "wild_in_use_after":observer.get(full.char(cap.WILD))[0],
                        "variable_ai_updates":observer.variable_ai_updates,
                        "capture_events":trace["events"],
                        "original_capture_entry_milestones":trace["tail"]["entry_milestones"]})
    return {"schema":"stoneage.pet.recovered25.wild_to_owned_capture.r1",
            "exe_sha256":cap.EXE_SHA,"archive_sha256":cap.ARCHIVE_SHA,
            "accepted_creation_return_sha256":SOURCE_SHA,"case_count":len(results),"cases":results,
            "capture_variable_ai_helper_sha256":VARIABLE_AI_SHA,
            "complete_native_record_transfer":True,"separate_controlled_cpu_contexts":True,
            "battle_injury_overlay_only_on_wild_record":True,"full_native_capture_entry_executed":True,
            "actual_master_loader_executed":False,"full_original_process_started":False,
            "equipment_or_drop_cases_verified":False,"network_delivery_verified":False,
            "historical_official_deployment_verified":False,"original_assets_published":False,
            "official_closures":0}


class LoadedTransfer(Transfer):
    """Observe the pre-cap compliance result, without altering guest logic."""
    def __init__(self, raw, injured_hp, owner_level, effective_charm):
        super().__init__(raw, injured_hp, owner_level)
        self.effective_charm = effective_charm
        self.before_cap = None

    def initialize(self, cpu):
        super().initialize(cpu)
        self.put(full.char(cap.ACTOR)+cap.WORK_OFFSET+34*4,self.effective_charm)

    def observe(self, address):
        super().observe(address)
        if address == 0x538608:
            # Return from the original post-notice compliance call at
            # 0x538603. Our first free roster slot is index 2.
            if self.before_cap is not None:
                raise AssertionError("duplicate post-notice compliance return")
            character = self.get(full.char(cap.ACTOR)+cap.ROSTER_OFFSET+2*4)[0]
            if not cap.PET_START <= character < cap.PET_END:
                raise AssertionError("post-notice compliance lacks owned character")
            self.before_cap = {
                "character":character,
                "fixed_ai":self.get(full.char(character)+cap.WORK_OFFSET+36*4)[0],
                "variable_ai":self.get(full.int_field(character,FIELDS["variable_ai"]))[0],
                "owner_level":self.get(full.int_field(cap.ACTOR,8))[0],
                "effective_charm":self.get(full.char(cap.ACTOR)+cap.WORK_OFFSET+34*4)[0],
                "owner_transmigration":self.get(full.int_field(cap.ACTOR,79))[0],
                "pet_level":self.get(full.int_field(character,FIELDS["level"]))[0],
                "modai":self.get(full.int_field(character,FIELDS["modai"]))[0],
            }
            print(json.dumps({"capture_pre_cap":self.before_cap},sort_keys=True),file=sys.stderr,flush=True)


def derive_loaded_capture(raw, source_record, creation_report):
    """Use the real generated record, not a replacement master or birth fixture.

    A second bounded CPU context supplies controlled owner, roster and battle
    state. Capture success and failure cases share identical original record
    bytes, apart from the explicitly checked battle-injury overlay.
    """
    prior_path = ROOT / "evidence/source-screen/recovered25-loaded-master-creation-return.json"
    prior_bytes = prior_path.read_bytes()
    if sha(prior_bytes) != "2e664e23392a423750bf0e9c259c5bb4bf7d22bfabd4de25e90959fb2afaa3ce":
        raise ValueError("accepted loaded-master creator identity differs")
    prior = json.loads(prior_bytes)
    if json.loads(json.dumps(creation_report)) != prior:
        raise AssertionError("complete original loaded-master creation changed")
    if fields(source_record) != prior["birth_preallocation"]["native"]:
        raise AssertionError("real source record does not match accepted birth fields")
    if len(source_record) != cap.CHAR_STRIDE:
        raise AssertionError("incomplete original character record")
    # No item objects accompany this ordinary, no-equipment creation lane.
    # Reject dangling original item references rather than fabricating items.
    item_slots = struct.unpack_from("<50i", source_record, full.ITEMS_OFFSET)
    if any(i != -1 for i in item_slots):
        raise AssertionError("real generated record contains unresolved item references")
    _, take, _, _, _ = cap.original_image(raw, cap.SYMBOLS | full.SYMBOLS | {
        "_ENEMY_createEnemy": CREATOR, "_CHAR_PetAddVariableAi": VARIABLE_AI_START,
    })
    if sha(raw) != prior["exe_sha256"] or sha(take(VARIABLE_AI_START, VARIABLE_AI_END-VARIABLE_AI_START)) != VARIABLE_AI_SHA:
        raise ValueError("original capture executable or loyalty helper differs")
    condition = json.loads(full.R2B.read_bytes())["original_condition_table"]
    if sha(take(full.TABLE, full.TABLE_SIZE)) != condition["raw_table_sha256"]:
        raise ValueError("capture requirement table differs")
    key = fields(source_record)["template"]
    if key != 113 or key in {row["char_int_key_53_value"] for row in condition["rows"]}:
        raise AssertionError("ordinary loaded template no longer qualifies")
    # Inspect only the authenticated original caller slice. Keep this
    # separate from the helper arithmetic and do not infer a constant
    # across pet templates or owner inputs.
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    caller_start, caller_end = 0x5385e8, 0x538688
    caller_bytes = take(caller_start, caller_end-caller_start)
    caller_insns = list(Cs(CS_ARCH_X86, CS_MODE_32).disasm(caller_bytes, caller_start))
    if not caller_insns or caller_insns[-1].address + caller_insns[-1].size != caller_end:
        raise AssertionError("capture caller instruction boundary differs")
    caller = {"start":caller_start,"end":caller_end,"sha256":sha(caller_bytes),
              "instructions":[{"va":i.address,"mnemonic":i.mnemonic,"operands":i.op_str}
                              for i in caller_insns]}
    print(json.dumps({"capture_loyalty_caller":caller},sort_keys=True),file=sys.stderr,flush=True)
    from tools.pet_recovered25_capture_cap_candidate import project_capture_cap
    from tools.pet_recovered25_loyalty_model import visible_loyalty
    results = []
    configs = (
        ("ordinary_success", HOLES, PRESENT, 35, 100, 1, True, True),
        ("equal_owner_level", HOLES, PRESENT, 1, 100, 1, True, True),
        ("low_charm_success", HOLES, PRESENT, 35, 0, 100, True, True),
        ("full_roster", FULL, FULL, 35, 100, 1, False, True),
        ("score_rejection", HOLES, PRESENT, 35, 100, -100, False, False),
    )
    for name, slots, pool, owner_level, effective_charm, modifier, expected_success, score_pass in configs:
        observer = LoadedTransfer(source_record, 1, owner_level, effective_charm)
        trace = cap.replay(take, slots, pool, modifier=modifier,
                           level=prior["birth_preallocation"]["native"]["level"],
                           hp_mp=(prior["creation"]["hp"], 0), tail=observer)
        if observer.requirement_return != 1 or SCORE_ENTRY not in trace["tail"]["entry_milestones"]:
            raise AssertionError(f"ordinary capture gate differs: {name}")
        if observer.entry_work != {"max_hp":19, "quick":4, "capture_default":11,
                                   "pet_flag":1, "tactics":1}:
            raise AssertionError("real loaded capture inputs changed")
        if bool(trace["result_flag"]) != expected_success or (trace["roll"] < trace["score"]) != score_pass:
            raise AssertionError(f"capture result or score gate differs: {name}, score={trace['score']}, roll={trace['roll']}")
        created = trace["created_character"]
        after_wild = bytes(observer.cpu.mem_read(full.char(cap.WILD), cap.CHAR_STRIDE))
        owned_result = None
        if expected_success:
            if not cap.PET_START <= created < cap.PET_END:
                raise AssertionError("captured character not in owned partition")
            owned = bytes(observer.cpu.mem_read(full.char(created), cap.CHAR_STRIDE))
            expected_fields = dict(fields(source_record))
            updates = observer.variable_ai_updates
            pre = observer.before_cap
            if pre is None or pre["character"] != created or not 0 <= pre["fixed_ai"] <= 100:
                raise AssertionError("missing bounded pre-cap native observation")
            settlement = project_capture_cap(pre["fixed_ai"])
            delta = settlement.variable_ai
            print(json.dumps({"case":name,"pre_cap":pre,"expected_delta":delta,
                              "loyalty_updates":updates,"score":trace["score"],"roll":trace["roll"]},
                             sort_keys=True),file=sys.stderr,flush=True)
            expected_updates = [] if delta == 0 else [
                {"character":created,"before":0,"delta":delta,"after":delta}]
            if updates != expected_updates:
                raise AssertionError(f"native capture cap candidate differs: {updates} != {expected_updates}")
            # Run 47985147751/job 147203652933 measured FIXAI=100 and
            # delta=-4000 at owner level 35/charm 100. The earlier -1300
            # hypothesis was assigned to the wrong owner configuration.
            # Independently compare the accepted x87 model with the native
            # pre-cap observer, rather than only projecting the observed AI.
            predicted_pre = visible_loyalty(
                owner_level=owner_level, effective_charm=effective_charm,
                pet_level=pre["pet_level"], modai=pre["modai"],
                variable_ai=0, owner_valid=True,
                owner_transmigration=pre["owner_transmigration"])
            if (pre["owner_level"] != owner_level or
                    pre["effective_charm"] != effective_charm or
                    pre["variable_ai"] != 0 or pre["fixed_ai"] != predicted_pre):
                raise AssertionError(f"native pre-cap input/model differs: {name}: {pre}, predicted {predicted_pre}")
            expected_cap = {"ordinary_success": (100, -4000),
                            "equal_owner_level": (73, -1300),
                            "low_charm_success": (0, 0)}[name]
            if (pre["fixed_ai"], delta) != expected_cap:
                raise AssertionError(f"capture cap control did not cover expected branch: {name}")
            expected_fields["variable_ai"] = delta
            if fields(owned) != expected_fields:
                raise AssertionError("unaccounted real capture birth-field mutation")
            if (trace["pet"]["owner_work_83"] != cap.ACTOR or trace["pet"]["type"] != 3
                    or trace["roster_after"] != [3,4,created,6,-1]
                    or observer.get(full.char(cap.WILD))[0] != 0):
                raise AssertionError("real capture ownership/roster/release differs")
            owned_result = {"index":created, "birth_fields":fields(owned),
                            "owner_index":trace["pet"]["owner_work_83"],
                            "roster":trace["roster_after"],
                            "fixed_ai":observer.get(full.char(created)+cap.WORK_OFFSET+36*4)[0],
                            "rebirth_count":observer.get(full.int_field(created,79))[0]}
            if owned_result["rebirth_count"] != 0:
                raise AssertionError("ordinary captured pet rebirth identity not initialized")
            if owned_result["fixed_ai"] != settlement.fixed_ai:
                raise AssertionError("native final FIXAI differs from initial capture cap")
        elif (created != -1 or trace["roster_after"] != slots or after_wild != observer.transfer_record
              or observer.variable_ai_updates or observer.before_cap is not None):
            raise AssertionError("failed real capture changed wild record, roster or loyalty")
        results.append({"case":name,"source_record_sha256":sha(source_record),
                        "transfer_sha256":sha(observer.transfer_record),
                        "record_bytes":len(source_record),"battle_overlay":{"hp_before":19,"hp_after":1},
                        "entry_work":observer.entry_work,"owner_level":owner_level,"effective_charm":effective_charm,
                        "modifier":modifier,"pre_cap":observer.before_cap,
                        "score":trace["score"],"roll":trace["roll"],"result":bool(trace["result_flag"]),
                        "owned":owned_result,"wild_in_use_after":observer.get(full.char(cap.WILD))[0],
                        "variable_ai_updates":observer.variable_ai_updates,
                        "entry_milestones":trace["tail"]["entry_milestones"]})
    return {"schema":"stoneage.pet.recovered25.loaded_master_capture.r1",
            "archive_sha256":prior["archive_sha256"],"exe_sha256":prior["exe_sha256"],
            "accepted_creator_report_sha256":sha(prior_bytes),"template":key,"instance":119,
            "actual_master_loader_executed":True,"complete_ordinary_creator_return_verified":True,
            "full_native_capture_entry_executed":True,"complete_native_record_transfer":True,
            "separate_controlled_cpu_contexts":True,"battle_injury_overlay_only_on_wild_record":True,
            "loaded_master_tables_unchanged_at_creator_return":True,"controlled_owner_roster_and_battle":True,
            "case_count":len(results),"cases":results,"capture_loyalty_caller":caller,
            "loyalty_delta_formula_verified_for_observed_cases":True,
            "loyalty_delta_rule":"100 * min(0, 60 - pre_cap_fixed_ai)",
            "initial_capture_cap_only":True,"equipment_or_drop_cases_verified":False,
            "natural_rng_distribution_verified":False,"full_original_process_started":False,
            "historical_official_deployment_verified":False,"original_assets_published":False,"official_closures":0}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive",type=Path,required=True)
    parser.add_argument("--exe",type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(derive(args.archive,args.exe),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
