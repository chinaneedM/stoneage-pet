"""Original ordinary Attack return consumer, not a full command-loop replay.

Re-use the exact archived BATTLE_Command body and already executed entry.
Static bounded profit-call window plus native CPU execution of the immediate
return store and mode comparison, with explicit controlled frame/registers.
"""
import argparse, hashlib, json, struct
from pathlib import Path
from tools.pet_recovered25_exact_member_recovery import acquire
from tools.pet_recovered25_wild_birth_replay import map_image

def derive(work):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBX,
        UC_X86_REG_EDX, UC_X86_REG_EBP, UC_X86_REG_ESP, UC_X86_REG_EIP)
    exe,source=acquire(work)
    raw=exe.read_bytes()
    prior=json.loads(Path("evidence/source-screen/recovered25-native-battle-readiness-r1.json").read_bytes())
    entry=json.loads(Path("evidence/source-screen/recovered25-native-target-adjust-r3.json").read_bytes())
    assert hashlib.sha256(raw).hexdigest()==prior["exe_sha256"]==entry["exe_sha256"]
    command=prior["static"]["BATTLE_Command"]
    assert (command["start"],command["end"])==(5397264,5435120)
    assert command["sha256"]=="635e78643b3bf600cfdf587416f17dc2e3f90b3b736e7826ac64e49ce35c809c"
    cpu=Uc(UC_ARCH_X86,UC_MODE_32)
    map_image(cpu,raw)
    body=bytes(cpu.mem_read(command["start"],command["end"]-command["start"]))
    assert hashlib.sha256(body).hexdigest()==command["sha256"]
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    ins=list(cs.disasm(body,command["start"]))
    assert ins and ins[-1].address+ins[-1].size==command["end"]
    bysite={v.address:v for v in ins}
    recorded={v["site"]:v for v in command["calls"]}
    actual=[(v.address,v.operands[0].imm) for v in ins
            if v.mnemonic=="call" and v.operands[0].type==X86_OP_IMM]
    assert actual==[(v["site"],v["target"]) for v in command["calls"]]
    attacks=[v for v in command["calls"] if "BATTLE_Attack" in v["labels"]]
    assert len(attacks)==7 and attacks[0]["site"]==5409394
    assert attacks[0]["return"]==5409399 and attacks[0]["target"]==5461792
    old=entry["continuation"]["caller_context"]
    assert any(v["address"]==5409394 and "_BATTLE_Attack" in v["names"] for v in old)
    assert entry["continuation"]["attack_caller_matches"]==6
    # Scope: the exact ordinary caller post-return block, ending before the
    # first downstream experience/item call. Do not execute profit yet.
    first=5409399;stop=5409417;profit=5409498
    assert "BATTLE_AddExpItem" in recorded[profit]["labels"]
    prefix=[v for v in ins if first<=v.address<stop]
    assert [v.mnemonic for v in prefix]==["cmp","mov","sete","xor"]
    assert prefix[-1].address+prefix[-1].size==stop
    def describe(v):
        row={"site":v.address,"op":v.mnemonic,"operands":v.op_str}
        if v.address in recorded:row["call_labels"]=recorded[v.address]["labels"]
        return row
    assert bysite[first].op_str=="dword ptr [0x6bf3b0], 3"
    assert bysite[5409406].op_str=="dword ptr [ebp - 0xbf4], eax"
    window=[describe(v) for v in ins if first<=v.address<=profit]
    scratch=0x20000000;cpu.mem_map(scratch,0x40000)
    frame=scratch+0x10000
    saved=cpu.context_save()
    put=lambda n:struct.pack("<I",n&0xffffffff)
    get=lambda a:struct.unpack("<I",bytes(cpu.mem_read(a,4)))[0]
    rows=[]
    for ret in (0,1):
        for mode in (0,3):
            cpu.context_restore(saved)
            cpu.mem_write(frame-0xbf4,put(0xdeadbeef))
            cpu.mem_write(0x6bf3b0,put(mode))
            cpu.reg_write(UC_X86_REG_EBP,frame)
            cpu.reg_write(UC_X86_REG_ESP,frame-0x2000)
            cpu.reg_write(UC_X86_REG_EAX,ret)
            cpu.reg_write(UC_X86_REG_EBX,0x123456aa)
            cpu.reg_write(UC_X86_REG_EDX,0xdeadbeef)
            cpu.emu_start(first,stop,count=4)
            row={"controlled_attack_return":ret,"controlled_mode_global":mode,
                 "stored_return":get(frame-0xbf4),
                 "bl":cpu.reg_read(UC_X86_REG_EBX)&255,
                 "edx":cpu.reg_read(UC_X86_REG_EDX),
                 "end_pc":cpu.reg_read(UC_X86_REG_EIP)}
            assert row["stored_return"]==ret and row["bl"]==int(mode==3)
            assert row["edx"]==0 and row["end_pc"]==stop
            rows.append(row)
    return {"schema":"stoneage.pet.recovered25.native_ordinary_caller.r1",
            "source":source,"command_sha256":command["sha256"],
            "direct_call_count":len(actual),"attack_calls":attacks,
            "prior_entry_matches":6,"ordinary_call":attacks[0],
            "profit_call":recorded[profit],"postreturn_static_window":window,
            "executed_prefix":rows,"matched":len(rows),
            "scope":"Exact four native instructions after the ordinary Attack return, controlled return and mode values; bounded static window to first AddExpItem call. No execution of profit, full caller, death accounting, or new production admission.",
            "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--work",required=True)
    print(json.dumps(derive(p.parse_args().work),sort_keys=True))
