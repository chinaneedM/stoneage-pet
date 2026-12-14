"""Original TW10 state 2: bounded backward slice of action/speed argument.

Trace EBP definitions and the actual branch conditions on paths reaching
the original selector call. An incoming register or a call is an explicit
boundary. No assumed combat semantics or fabricated packet values.
"""
import argparse
from collections import deque
import json
from pathlib import Path
from capstone.x86_const import X86_OP_REG, X86_OP_MEM
from pet_tw10_battle_object_trace import (BASE,LOW,HIGH,walk,describe,operand,
    native_tables,MEMBERS,require,sha)

ROOT=0x43732e
TARGET=0x437469
ALIASES={"ebp":{"ebp","bp","bpl"},"esi":{"esi","si","sil"},
         "edi":{"edi","di","dil"},"eax":{"eax","ax","al","ah"},
         "ebx":{"ebx","bx","bl","bh"},"ecx":{"ecx","cx","cl","ch"},
         "edx":{"edx","dx","dl","dh"},"esp":{"esp","sp","spl"}}


def reaching(nodes,entry,target):
    require(entry in nodes and target in nodes,"slice endpoints missing")
    predecessors={a:[] for a in nodes}
    for a,(_,successors,_,_) in nodes.items():
        for b in successors:
            if b in nodes:
                predecessors[b].append(a)
    reverse={target}; todo=[target]
    while todo:
        for a in predecessors[todo.pop()]:
            if a not in reverse:
                reverse.add(a);todo.append(a)
    require(entry in reverse,"entry cannot reach target")
    return reverse,predecessors


def effects(ins,reg):
    reads,writes=ins.regs_access()
    alias=ALIASES[reg]
    return (any(ins.reg_name(r) in alias for r in reads),
            any(ins.reg_name(r) in alias for r in writes))


def definitions(nodes,predecessors,allowed,*,entry,target,register):
    # Include both sides of merges, terminating at any write (including
    # partial-register writes) or call boundary. Never treat a callee as pure.
    found={}; todo=deque(predecessors[target]); seen=set()
    while todo:
        a=todo.popleft()
        if a not in allowed or a in seen:
            continue
        seen.add(a)
        ins,_,frontier,callee=nodes[a]
        reads,writes=effects(ins,register)
        if frontier in ("direct_call_not_followed","indirect_call"):
            found[a]={"kind":"call_boundary","register":register,"callee":callee,**describe(ins)}
        elif writes:
            found[a]={"kind":"register_definition","register":register,"reads_previous":reads,**describe(ins)}
        else:
            if a==entry:
                found[a]={"kind":"incoming_at_entry","register":register,"va":a}
            else:
                todo.extend(predecessors[a])
    return [found[a] for a in sorted(found)]


def replay(exe):
    n,digest=MEMBERS["source/sa_3.exe"]
    require((len(exe),sha(exe))==(n,digest),"original executable fingerprint")
    native=native_tables(exe)
    require(native["state_dispatch_va"]["2"]==ROOT and
            native["direct_calls_va"][hex(TARGET)]==0x43c380,"entry pin mismatch")
    nodes=walk(exe,BASE,[ROOT],low=LOW,high=HIGH)
    allowed,pred=reaching(nodes,ROOT,TARGET)
    definitions_by_use=[]
    # The static witness shows push 1, push ebp, push esi, mov [esi+300],ebp.
    uses=[]
    for a in sorted(allowed):
        ins,_,_,_=nodes[a]
        if 0x43745f<=a<TARGET:
            for reg in ("ebp","esi"):
                if effects(ins,reg)[0]:
                    uses.append((reg,a))
    require(len(uses)>=4,"expected selector argument uses missing")
    for reg,a in uses:
        definitions_by_use.append(dict(use_va=a,register=reg,
            reaching_definitions=definitions(nodes,pred,allowed,entry=ROOT,target=a,register=reg)))
    branches=[]
    for a in sorted(allowed):
        ins,succ,frontier,callee=nodes[a]
        if len(succ)>1:
            # Flag producer is only a unique, contiguous predecessor, not
            # a guess from the preceding bytes or an infeasible path.
            prev=pred[a]
            condition=None
            if len(prev)==1:
                pi=nodes[prev[0]][0]
                if pi.address+pi.size==a:
                    condition=describe(pi)
            branches.append(dict(**describe(ins),successors=list(succ),
                target_reachable_successors=[b for b in succ if b in allowed],
                unique_adjacent_predecessor=condition))
    rows=[dict(**describe(nodes[a][0]),successors=list(nodes[a][1]),
        frontier=nodes[a][2],callee=nodes[a][3]) for a in sorted(allowed)]
    return dict(schema="stoneage.pet.tw10.state2-action-source.r1",
        exe_sha256=digest,entry=ROOT,selector_call=TARGET,
        state_reachable_instructions=len(nodes),reverse_reachable_instructions=len(allowed),
        argument_uses=definitions_by_use,branch_conditions=branches,
        target_reachable_instruction_graph=rows,
        call_side_effects_resolved=False,path_feasibility_proven=False,
        packet_to_action_mapping_verified=False,original_instruction_execution=False,
        npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe",required=True,type=Path)
    p.add_argument("--write",required=True,type=Path)
    a=p.parse_args()
    r=replay(a.exe.read_bytes())
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_STATE2_ACTION_SOURCE",r["state_reachable_instructions"],r["reverse_reachable_instructions"],
          len(r["argument_uses"]),len(r["branch_conditions"]))
    for row in r["argument_uses"]:
        print("TW10_STATE2_ARGUMENT",json.dumps(row,sort_keys=True,separators=(",",":")))
    for row in r["branch_conditions"][:40]:
        print("TW10_STATE2_BRANCH",json.dumps(row,sort_keys=True,separators=(",",":")))
    for row in r["target_reachable_instruction_graph"][:160]:
        print("TW10_STATE2_NODE",json.dumps(row,sort_keys=True,separators=(",",":")))
