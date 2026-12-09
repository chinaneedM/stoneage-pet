"""Original active-follower watch boundary on a native-placed pet.

Descendant source supplies the candidate eight-argument ABI and conflicting
timeout hypotheses only. Execute exact native watch and native pickup on one
machine, with a controlled observer object identity and explicit clock. Preserve
all unknown dependencies; no forced branch or guessed timeout is admitted.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as forward
from tools import pet_recovered25_native_pickup_fixture as pickup
from tools.pet_recovered25_wild_birth_preflight import code_symbols, describe_operand

ROOT=Path(__file__).resolve().parents[1]
WATCH=4656928
WATCH_END=4658224
PICKUP=4677264
PICKUP_SITE=4657672
CLOCK=0x6BF390
OWNER,PET=1,2
OWNER_OBJECT,PET_OBJECT=1,2
NATIVE={"PET_Watchfunc","CHAR_getInt","CHAR_getIntStrict","CHAR_getWorkInt",
        "CHAR_CHECKINDEX","CHAR_setWorkInt","CHAR_setInt","CHAR_getChar","CHAR_getFlg"}
SOURCE_COMPARISON=ROOT/"evidence/source-screen/recovered25-follow-lifecycle-descendant-comparison.json"


def derive(archive,executable,*,return_trial=False):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_EBP
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_EFLAGS
    raw=executable.read_bytes()
    capture.verify_archive(archive,json.loads(capture.REPORT.read_bytes())["source_member"],raw)
    _,take,*_=capture.original_image(raw,capture.SYMBOLS)
    names,starts,sections=defaultdict(set),defaultdict(set),{}
    for name,address,kind,storage,section in code_symbols(raw):
        if name==".text":continue
        names[address].add(name.lstrip("_"));sections[address]=section
        if name.startswith("_") and (kind&32 or storage in (2,3)):starts[section].add(address)
    assert "PET_Watchfunc" in names[WATCH] and "CHAR_pickupFollowPet" in names[PICKUP]
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    def window(lo):
        hi=min(x for x in starts[sections[lo]] if x>lo)
        data=take(lo,hi-lo);ins=list(cs.disasm(data,lo))
        assert ins and ins[-1].address+ins[-1].size==hi
        return hi,data,ins
    def row(i):
        return {"site":i.address,"mnemonic":i.mnemonic,
                "operands":[describe_operand(o,i) for o in i.operands],
                "instruction_sha256":sha256(bytes(i.bytes)).hexdigest()}
    def static(lo,sites):
        hi,data,ins=window(lo)
        direct=[]
        for n,i in enumerate(ins):
            if i.mnemonic not in ("call","jmp") or not i.operands or i.operands[0].type!=X86_OP_IMM:continue
            a=i.operands[0].imm
            if i.address in sites or i.mnemonic=="call" and names[a]&{"CHAR_walk","CHAR_getWorkInt","CHAR_setWorkInt","CHAR_pickupFollowPet","CHAR_charSaveFromConnect"}:
                direct.append({"site":i.address,"target":a,"names":sorted(names[a]),
                    "preceding":[row(k) for k in ins[max(0,n-14):n]],
                    "following":[row(k) for k in ins[n+1:n+4]]})
        constants=[row(i) for i in ins if i.mnemonic in ("cmp","add","sub","lea") and
                    any(o.type==X86_OP_IMM and o.imm in (999,1000,1001,3599,3600,3601,35999999,36000000,36000001)
                        or o.type==X86_OP_MEM and o.mem.disp in (999,1000,1001,3599,3600,3601,35999999,36000000,36000001)
                        for o in i.operands)]
        refs=sorted({o.mem.disp for i in ins for o in i.operands
                    if o.type==X86_OP_MEM and o.mem.base==X86_REG_EBP and not o.mem.index and o.mem.disp>=8})
        return {"start":lo,"end":hi,"sha256":sha256(data).hexdigest(),"positive_ebp_refs":refs,
                "direct_contexts":direct,"candidate_constants":constants}
    watch=static(WATCH,{PICKUP_SITE})
    assert watch["end"]==WATCH_END
    assert any(e["site"]==PICKUP_SITE and e["target"]==PICKUP for e in watch["direct_contexts"])
    assert all(x in range(8,40,4) for x in watch["positive_ebp_refs"])
    walk=static(4612048,{4613021,4613995})
    logout=static(4465536,{4466547})
    assert all(any(e["site"]==site and e["target"]==PICKUP for e in record["direct_contexts"])
               for record,site in ((walk,4613021),(walk,4613995),(logout,4466547)))
    windows={};edges={}
    for a,aliases in sorted(list(names.items())):
        if not aliases&NATIVE:continue
        hi,data,ins=window(a)
        windows[a]=hi
        for i in ins:
            if i.mnemonic=="call" and i.operands and i.operands[0].type==X86_OP_IMM:
                edges[i.operands[0].imm,i.address+i.size]=True
    place=forward.derive(archive,executable,post_notice=True,post_getchar=True,post_log=True,return_runner=True)
    collect=pickup.native_pickup(archive,executable,joined=True,post_status=True,post_talk=True,post_log=True,
        baseline=ROOT/"evidence/source-screen/recovered25-native-pickup-roster-map-join.json",return_runner=True)
    stride,work=capture.CHAR_STRIDE,capture.WORK_OFFSET
    owner=forward.POOL+OWNER*stride;pet=forward.POOL+PET*stride
    stack=forward.STACK;stack_size=0x10000;stop=forward.STOP
    def trial(elapsed,*,actor_type=1,owner_work83=OWNER,lost_observer=None,cleanup_observer=None,post_cleanup_pickup=False):
        cpu,placed=place(native_object=True,map_mode="empty",notice_return=0,
                         shared_mode=True,initial_slot=4)
        assert placed["native_return"]==1 and placed["owner_follow_work"]==PET
        def put(a,*v):cpu.mem_write(a,struct.pack(f"<{len(v)}i",*v))
        def get(a,n=1):return struct.unpack(f"<{n}i",cpu.mem_read(a,4*n))
        def snapshot():
            return {"roster":list(get(owner+forward.ROSTER,5)),
                    "follow":get(owner+work+0x74*4)[0],
                    "pet_object":get(pet+work+0x46*4)[0],
                    "pet_put_time_raw":get(pet+160)[0],
                    "pet_work85":get(pet+work+85*4)[0],
                    "pet_work86":get(pet+work+86*4)[0],
                    "object_type":get(forward.OBJECTS+PET_OBJECT*forward.OBJECT_STRIDE)[0]}
        before_type=snapshot()
        # Native placement fixture did not initialize character kinds. This
        # explicit environmental fixture is separate from native ownership.
        put(owner+4+54*4,actor_type);put(pet+4+54*4,3)
        # R1 observed exact watch read of pet work83 and invalid index 0.
        # Explicit fixture owner binding; do not claim native placement wrote it.
        put(pet+work+83*4,owner_work83)
        placed_time=get(pet+160)[0]
        assert placed_time==123456789
        put(CLOCK,placed_time+elapsed)
        before=snapshot()
        sp=stack+0xD000
        put(sp,stop,PET_OBJECT,OWNER_OBJECT,1,120,121,3,0,0)
        cpu.reg_write(UC_X86_REG_ESP,sp);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        calls=[];controlled=[];writes=[];boundaries=[];pickup_request=[]
        def dispatch(machine,a,size,_):
            if a==stop:machine.emu_stop();return
            cur=machine.reg_read(UC_X86_REG_ESP)
            ret,*args=get(cur,6)
            if a in windows:calls.append({"address":a,"names":sorted(names[a]),"return_site":ret,"args":args})
            if any(lo<=a and a+size<=hi for lo,hi in windows.items()):return
            aliases=names[a]
            if a==PICKUP and ret==PICKUP_SITE+5 and (a,ret) in edges:
                assert args[:2]==[OWNER,PET]
                pickup_request.append({"address":a,"return_site":ret,"args":args[:2]})
                machine.emu_stop();return
            if (a,ret) not in edges:
                boundaries.append({"kind":"unadmitted_edge","address":a,"names":sorted(aliases),"return_site":ret})
                machine.emu_stop();return
            if "OBJECT_getType" in aliases and args[0] in (OWNER_OBJECT,PET_OBJECT):v=1
            elif "OBJECT_getIndex" in aliases and args[0] in (OWNER_OBJECT,PET_OBJECT):v=OWNER if args[0]==OWNER_OBJECT else PET
            elif aliases&{"CHAR_sendWatchEvent","getreent","fprintf"}:v=stack+0x200 if "getreent" in aliases else 0
            elif lost_observer is not None and ret == 4657946 and "LogPet" in aliases:v=0
            elif lost_observer is not None and ret == 4657954 and "CHAR_getUseName" in aliases and args[0] == PET:
                v=stack+0x200+192
            elif lost_observer is not None and aliases&{"print","printf"}:v=0
            else:
                boundary={"kind":"unadmitted_dependency","address":a,"names":sorted(aliases),"return_site":ret}
                if lost_observer is not None and "CHAR_CharaDelete" in aliases:
                    boundary["first_argument"]=args[0]
                boundaries.append(boundary)
                machine.emu_stop();return
            controlled.append({"address":a,"names":sorted(aliases),"return_site":ret,"args":args,"return":v})
            machine.reg_write(UC_X86_REG_EAX,v&0xffffffff)
            machine.reg_write(UC_X86_REG_ESP,cur+4)
            machine.reg_write(UC_X86_REG_EIP,ret)
        def write(machine,access,a,size,value,_):
            if stack<=a and a+size<=stack+stack_size:return
            if forward.POOL<=a and a+size<=forward.POOL+4*stride:
                writes.append({"address":a,"size":size,"value":value&((1<<(size*8))-1)});return
            boundaries.append({"kind":"unadmitted_write","address":a,"size":size})
            raise RuntimeError("watch write outside explicit actor fixture")
        def execute(start):
            hooks=(cpu.hook_add(UC_HOOK_CODE,dispatch),cpu.hook_add(UC_HOOK_MEM_WRITE,write))
            try:
                cpu.emu_start(start,stop,count=30000)
                return None
            except Exception as exc:
                return type(exc).__name__+": "+str(exc)
            finally:
                for h in hooks:cpu.hook_del(h)
        error=execute(WATCH);inverse=None;resumed=False
        at_pickup=snapshot() if pickup_request else None
        if pickup_request and not error and not boundaries:
            assert len(pickup_request)==1 and cpu.reg_read(UC_X86_REG_EIP)==PICKUP
            context=cpu.context_save()
            stack_snapshot=bytes(cpu.mem_read(stack,stack_size))
            cur=cpu.reg_read(UC_X86_REG_ESP)
            ret=pickup_request[0]["return_site"]
            try:
                inverse=collect(shared=cpu,selector=PET,notice_return=0,status_return=0)
                if inverse["returned"] and inverse["error"] is None:
                    # Preserve native map/ownership writes, restoring only the
                    # suspended original caller registers and its stack.
                    cpu.context_restore(context)
                    cpu.mem_write(stack,stack_snapshot)
                    cpu.reg_write(UC_X86_REG_EAX,inverse["eax"]&0xffffffff)
                    cpu.reg_write(UC_X86_REG_ESP,cur+4)
                    cpu.reg_write(UC_X86_REG_EIP,ret)
                    resumed=True
                    error=execute(ret)
            except Exception as exc:
                error=type(exc).__name__+": "+str(exc)
        extra = {}
        if lost_observer is not None:
            boundary, = boundaries
            if error or boundary["names"] != ["CHAR_CharSaveLostPet"]:
                raise ValueError("The original watch did not reach the lost-pet boundary cleanly")
            before_save = snapshot()
            save_result = lost_observer(cpu, boundary)
            extra = {"lost_pet_probe": save_result, "lost_pet_boundary": boundary,
                     "before_lost_pet_save": before_save,
                     "after_lost_pet_save": snapshot()}
            if save_result["returned"]:
                boundaries.clear()
                error = execute(boundary["return_site"])
                extra["watch_resumed_after_lost_save"] = True
                if cleanup_observer is not None and not error:
                    cleanup_boundary, = boundaries
                    if cleanup_boundary["names"] != ["CHAR_CharaDelete"]:
                        raise ValueError("The resumed watch did not reach the cleanup boundary")
                    cleanup = cleanup_observer(cpu, cleanup_boundary)
                    extra.update(cleanup_probe=cleanup, cleanup_boundary=cleanup_boundary)
                    if cleanup["returned"]:
                        boundaries.clear()
                        error = execute(cleanup_boundary["return_site"])
                        extra["watch_resumed_after_cleanup"] = True
        result = {"elapsed":elapsed,"controlled_mover_kind":actor_type,"controlled_owner_work83":owner_work83,
                "native_placement_return":placed["native_return"],"before_type_fixture":before_type,
                "before_watch":before,"clock_value":placed_time+elapsed,"native_calls":calls,
                "controlled_dependencies":controlled,"watch_actor_writes":writes,"boundaries":boundaries,
                "pickup_requests":pickup_request,"at_pickup":at_pickup,"native_pickup":inverse,
                "original_caller_resumed":resumed,"after":snapshot(),"error":error,
                "watch_returned":cpu.reg_read(UC_X86_REG_EIP)==stop and cpu.reg_read(UC_X86_REG_ESP)==sp+4 and not error and not boundaries, **extra}
        if post_cleanup_pickup:
            if not result["watch_returned"] or not result.get("cleanup_probe", {}).get("returned"):
                raise ValueError("Post-cleanup pickup requires an actual returned original watcher")
            result["post_cleanup_pickup"] = collect(shared=cpu, selector=-1, stale_after_cleanup=True)
        return result
    if return_trial:
        return trial
    cases={str(t):trial(t) for t in (0,3599,3600,3601,35999999,36000000)}
    cases["invalid_owner_after_3600"]=trial(3600,owner_work83=0)
    cases["nonplayer_after_3600"]=trial(3600,actor_type=3)
    return {"schema":"stoneage.pet.recovered25.native_follow_watch.r2",
            "prior_r1":{"artifact_id":16250156871,"raw_blob":"8a4674358a15e574b4650dbb1d23b2b3dc4e2221","raw_sha256":"97e7130d9d03bf4f0d56cd574f1865e1d67067b435bbc1b8a5067c3ac722bb7f","normal_returns":3,"invalid_owner_work83":0},
            "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
            "descendant_comparison_sha256":sha256(SOURCE_COMPARISON.read_bytes()).hexdigest(),
            "watch_static":watch,"walk_static":walk,"logout_static":logout,"cases":cases,
            "counts":{"total":len(cases),"normal_watch_returns":sum(c["watch_returned"] for c in cases.values()),
                      "pickup_requested":sum(bool(c["pickup_requests"]) for c in cases.values()),
                      "native_pickup_resumed":sum(c["original_caller_resumed"] for c in cases.values())},
            "scope":"Native placed pet plus explicit controlled observer identity, actor kind and clock; same machine native pickup if requested; movement/logout static only; no client/server, actual map allocator or unobserved loss behavior claimed.",
            "live_world_executed":False,"official_closures":0,"npc_locked":True}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
