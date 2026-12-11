"""Bounded direct AI target commits observed in 96 original outer calls.

Do not conflate the normal AI scratch result with the final raw COM2.
Group no-target output in this evidence is initialized to zero and offsets
to the opposing side; the one-actor wrapper retains the prior COM2.
No claim about unobserved scratch initialization or original full rounds.
"""
from hashlib import sha256
import json
from pathlib import Path
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parents[1]
EVIDENCE=ROOT/"evidence/source-screen/recovered25-native-direct-outer-ai-r1.zip"
ZIP_SHA="f94c87ab9887211d51e5850b3128059228cb77ad25a5b3ea4fa387f7a24d4850"
MEMBER_SHA="3240718244b450912886bc69b7b6e75ed0e98d006e5bff61acb44aee96d8c822"

def direct_commit(mode,local_target,*,prior_target,side,wrapper,can_move):
    if mode not in ("attack","guard","escape") or wrapper not in ("one","all"):
        raise ValueError("unqualified direct mode or outer wrapper")
    if type(side) is not int or side not in (0,1) or type(can_move) is not bool:
        raise ValueError("explicit side and mobility required")
    if type(prior_target) is not int or not -1<=prior_target<20:
        raise ValueError("invalid prior target")
    if wrapper=="one" and not can_move:
        raise ValueError("single-wrapper immobilization not admitted")
    if mode=="attack":
        if type(local_target) is not int or not 0<=local_target<10:
            raise ValueError("attack requires local opposing slot")
    elif local_target is not None:
        raise ValueError("direct no-target mode cannot take a target draw")
    command={"attack":1,"guard":2,"escape":4}[mode] if can_move else 0
    writes=[[3,command]]
    target=prior_target
    if wrapper=="all" or mode=="attack":
        target=(local_target if mode=="attack" else 0)+10*(side^1)
        writes.append([4,target])
    writes.append([0,3])
    return command,target,writes

def verify_archive():
    if sha256(EVIDENCE.read_bytes()).hexdigest()!=ZIP_SHA:
        raise ValueError("native direct ZIP drift")
    with ZipFile(EVIDENCE) as z:
        if z.namelist()!=["native-direct-outer-ai.json"] or z.testzip() is not None:
            raise ValueError("native direct ZIP member drift")
        raw=z.read(z.namelist()[0])
    if sha256(raw).hexdigest()!=MEMBER_SHA:raise ValueError("native direct member drift")
    r=json.loads(raw)
    assert r["matches"]==96 and not r["mismatches"]
    for row in r["cases"].values():
        e,a=row["expected"],row["actual"];o=e["outer"]
        cmd,target,writes=direct_commit(e["mode"],e["expected_target"],prior_target=o["initial_work"]["4"],
            side=o["side"],wrapper=o["function"],can_move=o["can_move"])
        assert row["matched"] and [[w["field"],w["value"]] for w in a["outer_work_writes"]]==writes
        assert a["final_work"]=={"0":3,"3":cmd,"4":target}
    return len(r["cases"])

if __name__=="__main__":print(verify_archive())
