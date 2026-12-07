"""Execute the pinned ordinary NPC pet rebirth caller and native GetAns.

Controlled external callbacks model character/pet/item reads, removal and
creation outcomes. The actual GetNewPet body is separately replayed by the
existing creation test; here its boundary is checked, not executed again.
Outer NPC dialogue eligibility, real setters, RNG and persistence remain open.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from tools.pet_recovered25_rebirth_binary_screen import EXE_SHA
from tools.pet_recovered25_rebirth_total_replay import sections,model
from tools.pet_recovered25_rebirth_distribution_replay import distribute

NPC,OWNER,TARGET=1,7,11
TARGET_ID=100
TARGET_COMPONENTS=(11,23,37,41)
HELPER_COMPONENTS=(43,7,19,3)
ITEM_IDS=(19624,19625,19628,19629,19632,19633,19671,19672,19687,19688)
RANGES=((19625,19628),(19629,19632),(19672,19687))


def pack(parts):
    return sum(v<<s for v,s in zip(parts,(24,16,8,0)))


def helper(pid=718,level=79,key=True,name=True):
    return {"id":pid,"level":level,"key":key,"name":name}


def fixture(name,helpers,prior=0,target_present=True,template_present=True,
            delete_failure=None,creation_failure=False):
    return dict(name=name,helpers=helpers,prior=prior,target_present=target_present,
                template_present=template_present,delete_failure=delete_failure,
                creation_failure=creation_failure)


def fixtures():
    return [
        fixture("first_718",{1:helper()}),
        fixture("first_401",{1:helper(401)}),
        fixture("second_401",{1:helper(401)},prior=1),
        fixture("second_reject_718",{1:helper()},prior=1),
        fixture("no_helper",{}),
        fixture("wrong_level",{1:helper(level=78),2:helper(level=80)}),
        fixture("wrong_owner_key",{1:helper(key=False)}),
        fixture("wrong_owner_name",{1:helper(name=False)}),
        fixture("scan_later_valid",{1:helper(401,key=False),3:helper(718)}),
        fixture("no_target_slot",{1:helper()},target_present=False),
        fixture("no_template",{1:helper()},template_present=False),
        fixture("delete_rejected",{1:helper()},delete_failure=1),
        fixture("creation_rejected_after_delete",{1:helper()},creation_failure=True),
        fixture("same_id_multiple_slots",{1:helper(),2:helper(level=78,key=False),3:helper(401)}),
        fixture("later_same_id_delete_failure",{1:helper(),2:helper(level=78)},delete_failure=2),
    ]


def expected(f):
    valid_ids=(401,) if f["prior"] else (718,401)
    selected=next((i for i,h in sorted(f["helpers"].items())
                   if h["id"] in valid_ids and h["level"]==79 and h["key"] and h["name"]),None)
    events=[]
    if selected is None:
        return 0,events,None
    chosen=f["helpers"][selected]["id"]
    if not f["target_present"] or not f["template_present"]:
        return 0,events,None
    m=min(sum(HELPER_COMPONENTS),150)
    total=model(m,sum(TARGET_COMPONENTS),130,0,f["prior"],64,(100.,1.3,1.2))
    allocation=distribute(TARGET_COMPONENTS,HELPER_COMPONENTS,m,total)
    for slot,h in sorted(f["helpers"].items()):
        if h["id"]!=chosen:
            continue
        events.append(("delete_helper",slot))
        if slot==f["delete_failure"]:
            return 0,events,allocation
    events.append(("create",TARGET,0,allocation))
    if f["creation_failure"]:
        return 0,events,allocation
    events.append(("set_int",TARGET,90,-1))
    for i,item in enumerate(ITEM_IDS):
        if any(lo<=item<=hi for lo,hi in RANGES):
            events.append(("delete_item",i))
    events.append(("event",71))
    return 1,events,allocation


def replay(data):
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EBP,UC_X86_REG_ESP,
        UC_X86_REG_EIP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW,UC_X86_REG_FPSW)
    if hashlib.sha256(data).hexdigest()!=EXE_SHA:
        raise ValueError("preserved executable fingerprint mismatch")
    base,rows=sections(data)
    pe,=struct.unpack_from("<I",data,0x3c)
    image_size,=struct.unpack_from("<I",data,pe+24+56)
    cpu=Uc(UC_ARCH_X86,UC_MODE_32)
    cpu.mem_map(base,(image_size+4095)&~4095)
    for rva,size,ptr in rows:
        if size:
            cpu.mem_write(base+rva,data[ptr:ptr+size])
    scratch=0x20000000
    cpu.mem_map(scratch,0x10000)
    sp,sentinel=scratch+0xc000,scratch+0xe000
    owner_key,owner_name,other_key,other_name,generic=(scratch+x for x in (0x100,0x200,0x300,0x400,0x500))
    for ptr,s in ((owner_key,b"owner-key"),(owner_name,b"owner-name"),
                  (other_key,b"other-key"),(other_name,b"other-name"),(generic,b"synthetic")):
        cpu.mem_write(ptr,s+b"\0")
    def read_i(addr):
        return struct.unpack("<i",cpu.mem_read(addr,4))[0]
    def cstr(ptr):
        s=bytearray()
        for i in range(128):
            c=cpu.mem_read(ptr+i,1)[0]
            if not c:
                return bytes(s)
            s.append(c)
        raise AssertionError("unterminated synthetic string")
    events=[]
    total_calls=[]
    f={}
    slots={}
    pets={}
    inventory={}
    state={}
    def hook(cpu,address,size,_):
        esp=cpu.reg_read(UC_X86_REG_ESP)
        def arg(i):
            return read_i(esp+4+4*i)
        if address==0x44b170:
            actual=tuple(arg(i) for i in range(5))
            assert actual==(min(sum(HELPER_COMPONENTS),150),sum(TARGET_COMPONENTS),130,0,f["prior"])
            total_calls.append(actual)
            return
        if 0x4c1a60<=address<0x4c26b0 or 0x44b170<address<0x44b280:
            return
        ret=0
        if address==0x42db90:
            who,key=arg(0),arg(1)
            if who==TARGET:
                ret={53:TARGET_ID,61:pack(TARGET_COMPONENTS),65:0,8:130,79:state["prior"]}[key]
            elif who in pets:
                h=pets[who]
                ret={53:h["id"],8:h["level"],61:pack(HELPER_COMPONENTS),65:1}[key]
            elif who==OWNER and key in (4,5,6):
                ret=0
            else:
                raise AssertionError(f"unexpected getInt {who},{key}")
        elif address==0x42ea10:
            assert arg(0)==OWNER and 0<=arg(1)<5
            ret=slots.get(arg(1),-1)
        elif address==0x42dc30:
            who,key=arg(2),arg(3)
            if who==OWNER:
                ret={2:owner_key,0:owner_name}.get(key,generic)
            elif who in pets:
                h=pets[who]
                ret={3:owner_key if h["key"] else other_key,
                     4:owner_name if h["name"] else other_name}.get(key,generic)
            elif who==TARGET:
                ret=generic
            else:
                raise AssertionError("unexpected char getter")
        elif address==0x55afc0:
            a,b=cstr(arg(0)),cstr(arg(1))
            ret=(a>b)-(a<b)
        elif address==0x46a210:
            ret=1
        elif address==0x46a100:
            assert (arg(0),arg(1))==(0,1)
            ret=TARGET_ID if f["template_present"] else TARGET_ID+1
        elif address==0x4c0080:
            assert (arg(0),arg(1))==(NPC,OWNER)
            slot=arg(2)
            assert slot in slots and slots[slot] in pets
            events.append(("delete_helper",slot))
            ret=int(slot!=f["delete_failure"])
            if ret:
                del slots[slot]
        elif address==0x46e190:
            assert (arg(0),arg(1),arg(2))==(OWNER,TARGET,0)
            vals=tuple(read_i(arg(3)+4*i) for i in range(4))
            events.append(("create",TARGET,0,vals))
            ret=-1 if f["creation_failure"] else TARGET
            if ret>=0:
                state["prior"]+=1
        elif address==0x42dcf0:
            assert (arg(2),arg(3),arg(4))==(TARGET,90,-1)
            events.append(("set_int",TARGET,90,-1))
        elif address==0x42e2e0:
            assert arg(2)==OWNER and 0<=arg(3)<20
            ret=inventory.get(arg(3),-1)
        elif address==0x4f71b0:
            ret=int(arg(2) in inventory.values())
        elif address==0x4f7500:
            assert arg(3)==0 and arg(2) in inventory.values()
            ret=ITEM_IDS[arg(2)-1000]
        elif address==0x4f76e0:
            assert arg(0) in inventory.values()
            ret=generic
        elif address==0x433ab0:
            slot=arg(3)
            assert arg(2)==OWNER and arg(4)==arg(5)==1 and slot in inventory
            events.append(("delete_item",slot))
            del inventory[slot]
        elif address==0x48fcc0:
            assert (arg(0),arg(1))==(OWNER,71)
            events.append(("event",71))
        elif address==0x55ad30:
            ret=scratch+0x600
        elif address==0x43f040:
            ret=generic
        elif address==0x55b000:
            cpu.mem_write(arg(0),b"synthetic\0")
        elif address in (0x55ae00,0x55af50,0x417f40,0x4180e0,
                         0x4387d0,0x43eaa0,0x471f90):
            pass
        else:
            raise AssertionError(f"unexpected NPC caller callback {address:#x}")
        ret_va,=struct.unpack("<I",cpu.mem_read(esp,4))
        cpu.reg_write(UC_X86_REG_EAX,ret&0xffffffff)
        cpu.reg_write(UC_X86_REG_ESP,esp+4)
        cpu.reg_write(UC_X86_REG_EIP,ret_va)
    cpu.hook_add(UC_HOOK_CODE,hook)
    reports=[]
    for f in fixtures():
        events.clear()
        total_calls.clear()
        slots.clear()
        pets.clear()
        inventory.clear()
        state["prior"]=f["prior"]
        if f["target_present"]:
            slots[0]=TARGET
        for slot,h in f["helpers"].items():
            idx=100+slot
            slots[slot]=idx
            pets[idx]=h
        inventory.update({i:1000+i for i in range(len(ITEM_IDS))})
        cpu.mem_write(sp,struct.pack("<I3i",sentinel,NPC,OWNER,TARGET))
        for reg,val in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),
                        (UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f),
                        (UC_X86_REG_FPSW,0)):
            cpu.reg_write(reg,val)
        cpu.emu_start(0x4c1a60,sentinel,count=100000)
        result,expected_events,allocation=expected(f)
        if (cpu.reg_read(UC_X86_REG_EIP)!=sentinel
                or cpu.reg_read(UC_X86_REG_EAX)!=result or events!=expected_events
                or cpu.reg_read(UC_X86_REG_FPCW)!=0x037f):
            raise AssertionError(f"{f['name']}: actual {events}, expected {expected_events}, result={cpu.reg_read(UC_X86_REG_EAX)}")
        reports.append({"fixture":f["name"],"result":result,
            "native_total_calls":len(total_calls),"side_effect_calls":list(events),
            "remaining_helper_slots":sorted(i for i in slots if i!=0),
            "remaining_item_ids":[ITEM_IDS[i] for i in sorted(inventory)]})
    return {"schema":"stoneage.pet.recovered25.rebirth_npc_caller_replay.r1",
        "exe_sha256":EXE_SHA,"cases":len(reports),"reports":reports,
        "native_total_executed":True,"native_creation_body_executed_in_this_replay":False,
        "external_state_callbacks_stubbed":True,"outer_dialogue_eligibility_verified":False,
        "full_native_rebirth_execution_verified":False,"official_closures":0,
        "original_assets_published":False}


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--exe",type=Path,required=True)
    args=ap.parse_args()
    print(json.dumps(replay(args.exe.read_bytes()),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
