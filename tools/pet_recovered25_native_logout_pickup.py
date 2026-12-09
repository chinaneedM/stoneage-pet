"""Bounded original logout caller join; no full logout or file I/O claim."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as placement
from tools import pet_recovered25_native_pickup_fixture as pickup
from tools.pet_recovered25_native_pickup_boundary import setup, PICKUP
from tools.pet_recovered25_native_follow_callers import decoded_edges

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "evidence/source-screen/recovered25-native-pickup-roster-map-join.json"
WINDOW = (4465536, 4468912, "9e6aa941c013b46fa2e81f6d99d783bacfcb88c4e8f1ad4ab924d95fe3b29f57")
ENTRY, SITE, RESUME, STOP = 4466532, 4466547, 4466552, 4466566


def derive(archive, executable):
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBP, UC_X86_REG_ESP,
        UC_X86_REG_EIP, UC_X86_REG_ESI, UC_X86_REG_EFLAGS)
    from capstone.x86_const import X86_OP_IMM
    _, take, names, _, cs = setup(archive, executable)
    lo, hi, digest = WINDOW
    body = take(lo, hi-lo)
    assert sha256(body).hexdigest() == digest and "CHAR_logout" in names[lo]
    ops, end, edges = decoded_edges(cs, body, lo, set(names))
    assert end == hi
    by = {i.address: i for i in ops}
    assert by[SITE].mnemonic == "call" and by[SITE].operands[0].imm == PICKUP[0]
    assert SITE+by[SITE].size == RESUME
    assert by[RESUME].mnemonic == "lea" and by[STOP].mnemonic == "cmp"
    # Direct and indirect call inventory; linear order is not execution order.
    calls = [{"site": i.address, "target": i.operands[0].imm if i.operands[0].type == X86_OP_IMM else None,
              "names": sorted(names.get(i.operands[0].imm, ())) if i.operands[0].type == X86_OP_IMM else [],
              "instruction_sha256": sha256(bytes(i.bytes)).hexdigest()}
             for i in ops if i.mnemonic == "call"]
    place = placement.derive(archive, executable, post_notice=True, post_getchar=True,
                             post_log=True, return_runner=True)
    collect = pickup.native_pickup(archive, executable, joined=True, post_status=True,
        post_talk=True, post_log=True, baseline=BASELINE, return_runner=True)
    stride, work, strings = capture.CHAR_STRIDE, capture.WORK_OFFSET, capture.STRINGS_OFFSET
    owner = placement.POOL + placement.OWNER*stride
    pet = placement.POOL + placement.PET*stride
    stack = placement.STACK
    outcomes = []
    for map_mode in ("empty", "occupied"):
        for mismatch in (False, True):
            cpu, placed = place(native_object=True, map_mode=map_mode, notice_return=0,
                                shared_mode=True, initial_slot=4)
            assert placed["native_return"] == 1 and placed["owner_follow_work"] == placement.PET
            def get(a,n=1):
                return struct.unpack("<"+"i"*n, cpu.mem_read(a,n*4))
            def put(a,*v):
                cpu.mem_write(a,struct.pack("<"+"i"*len(v),*v))
            def state():
                return {"follow": get(owner+work+116*4)[0],
                        "roster": list(get(owner+placement.ROSTER,5)),
                        "pet_object": get(pet+work+70*4)[0]}
            if mismatch:
                cpu.mem_write(pet+strings+3*64,b"fixture-mismatch\0".ljust(64,b"\0"))
            before = state()
            sp, bp = stack+0xD000, stack+0xE000
            put(bp-104, placement.OWNER)
            cpu.reg_write(UC_X86_REG_ESP,sp)
            cpu.reg_write(UC_X86_REG_EBP,bp)
            cpu.reg_write(UC_X86_REG_ESI,1)
            cpu.reg_write(UC_X86_REG_EFLAGS,2)
            request, trace = [], []
            def dispatch(machine,a,size,_):
                if a == PICKUP[0]:
                    cur = machine.reg_read(UC_X86_REG_ESP)
                    request.append(list(get(cur,3)))
                    machine.emu_stop()
                    return
                if a not in by or not ENTRY <= a < STOP:
                    raise ValueError(f"Unexpected logout instruction {a:#x}")
                trace.append(a)
            def write(machine,access,a,size,value,_):
                if not (stack <= a and a+size <= stack+0x10000):
                    raise ValueError("Unexpected logout caller write")
            def execute(entry):
                hooks = (cpu.hook_add(UC_HOOK_CODE,dispatch),cpu.hook_add(UC_HOOK_MEM_WRITE,write))
                try:
                    cpu.emu_start(entry,STOP,count=1000)
                finally:
                    for h in hooks: cpu.hook_del(h)
            execute(ENTRY)
            assert request == [[RESUME, placement.OWNER, -1]]
            assert cpu.reg_read(UC_X86_REG_EIP) == PICKUP[0]
            context = cpu.context_save()
            snapshot = bytes(cpu.mem_read(stack,0x10000))
            cur = cpu.reg_read(UC_X86_REG_ESP)
            result = collect(shared=cpu,selector=-1,notice_return=0,status_return=0)
            assert result["returned"] and not (result["stops"] or result["error"])
            assert result["eax"] == int(not mismatch)
            assert result["follower_after"] == -1
            if mismatch:
                assert result["roster_after"] == before["roster"]
                assert result["pet_object_after"] == before["pet_object"]
            else:
                assert placement.PET in result["roster_after"] and result["pet_object_after"] == -1
                assert result["object_type_after"] == 0
                assert result["tile_chain"] == ([1] if map_mode == "occupied" else [])
            assert result["unrelated_records_unchanged"] and result["unrelated_map_unchanged"]
            cpu.context_restore(context)
            cpu.mem_write(stack,snapshot)
            cpu.reg_write(UC_X86_REG_EAX,result["eax"])
            cpu.reg_write(UC_X86_REG_ESP,cur+4)
            cpu.reg_write(UC_X86_REG_EIP,RESUME)
            execute(RESUME)
            assert cpu.reg_read(UC_X86_REG_EIP) == STOP
            eax = cpu.reg_read(UC_X86_REG_EAX)
            assert eax == 200
            outcomes.append({"map_mode":map_mode,"identity_mismatch":mismatch,
                "before":before,"request":request[0],"pickup":result,
                "after":state(),"caller_trace":trace,"eax_at_next_comparison":eax})
    return {"schema":"stoneage.pet.recovered25.native_logout_pickup.r1",
        "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
        "window_sha256":digest,"call_inventory_static":calls,"cases":outcomes,
        "scope":"Controlled original logout entry at implicit pickup caller and immediate post-call arithmetic; native placement and pickup share one machine. Call inventory is static, not execution order. Full logout, later save/cleanup, file I/O and official deployment not executed.",
        "official_closures":0,"npc_locked":True}


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
