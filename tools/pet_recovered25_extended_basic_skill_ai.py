"""Exact census-bound extension of the unified AI, not a blanket skill gate.

Only 54 previously unadmitted structurally referenced ID1/2 slots. Require
the complete accepted census and original source digest identities, and
recompute the census before admitting these slots. Native differential
acceptance is a separate workflow requirement, not inferred from ID alone.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from types import MappingProxyType
from zipfile import ZipFile
from tools.pet_recovered25_unified_bound_ai import UnifiedBoundAI
from tools.pet_recovered25_weighted_skill_integration_census import derive as derive_census
from tools.pet_recovered25_rn_selector import DENOM, parse_candidate
from tools.stoneage_encount_chain_probe import configured_file, setup_values, parse_enemy
from tools.stoneage_recovered25_encounter_runtime import _enemy

ROOT=Path(__file__).resolve().parents[1]
CENSUS=ROOT/"evidence/source-screen/recovered25-weighted-skill-integration-census-r1.zip"
ZIP_SHA="5f1c566df000920a9e98410689f59eee126cacef260cd2fa1a9d82558e51a843"
MEMBER_SHA="af9ac5de19476a8fc325554b2588ab0f1c251ce03c688ac6701f088ccb4dc912"

def draws_for(option,slot,target):
    if target not in (0,5):raise ValueError("controlled target required")
    o=parse_candidate(option)
    w=o.skill_weights[slot]
    if w<=0:raise ValueError("positive weight required")
    start=o.attack_weight+o.guard_weight+o.magic_weight+o.escape_weight+sum(o.skill_weights[:slot])
    lo=(start*DENOM+o.total_weight-1)//o.total_weight
    hi=((start+w)*DENOM+o.total_weight-1)//o.total_weight-1
    mode=(lo+hi)//2
    return (mode,*(() if o.target_selection==1 else (0,)),DENOM//4 if target==0 else 3*DENOM//4)

class ExtendedBasicSkillAI(UnifiedBoundAI):
    def __init__(self,*,data,setup):
        super().__init__(data=data,setup=setup)
        if sha256(CENSUS.read_bytes()).hexdigest()!=ZIP_SHA:
            raise ValueError("accepted census ZIP drift")
        with ZipFile(CENSUS) as z:
            if z.namelist()!=["weighted-skill-integration-census.json"] or z.testzip() is not None:
                raise ValueError("census archive member drift")
            raw=z.read(z.namelist()[0])
        if sha256(raw).hexdigest()!=MEMBER_SHA:raise ValueError("census member drift")
        census=json.loads(raw)
        if derive_census(data,setup)!=census:raise ValueError("live census differs from accepted evidence")
        candidates=[x for x in census["priority_candidates"] if x["skill"] in (1,2)]
        if Counter(x["skill"] for x in candidates)!={1:38,2:16}:
            raise ValueError("new slot population drift")
        ep=configured_file(data,setup_values(setup),"enemyfile",["enemy*.txt"])
        _,rows,bad,_,_=parse_enemy(ep)
        if bad:raise ValueError("enemy parse drift")
        byid={}
        for row in rows:byid.setdefault(row["id"],row)
        self.previous_ids=frozenset(self.variants)
        variants=dict(self.variants);slots=dict(self.slots);cases={}
        for x in candidates:
            eid,slot,sid=x["enemy"],x["slot"],x["skill"]
            row=byid[eid];v=_enemy(row);t=self.templates[v.tempno]
            if ((eid,slot) in slots or t.skill_slot_ids[slot]!=sid or
                x["template"]!=v.tempno or not x["registered"] or
                parse_candidate(v.tactics_option).skill_weights[slot]!=x["weight"] or
                not x["selector_qualified"] or not x["area_count"]):
                raise ValueError("extra slot binding drift")
            if eid in variants and variants[eid]!=v:raise ValueError("variant identity conflict")
            variants[eid]=v;slots[eid,slot]=sid
            cases[f"source:{eid}:{slot}"]=MappingProxyType({"enemy":eid,"slot":slot,
                "skill_id":sid,"option":v.tactics_option,"template":v.tempno,
                "draws":draws_for(v.tactics_option,slot,0)})
        if len(cases)!=54 or len({x["enemy"] for x in cases.values()})!=41 or len(slots)!=90:
            raise ValueError("extended slot population drift")
        self.variants=MappingProxyType(variants)
        self.slots=MappingProxyType(slots)
        self.extra_cases=MappingProxyType(cases)

    def command_for_selection(self,spawn,choice,*,prior_target):
        # Do not silently admit direct modes on previously unadmitted variants.
        # They remain candidates for the later original direct-mode binding.
        if (spawn.variant.enemy_id not in self.previous_ids and choice.decision is not None
            and choice.decision.kind!="skill"):
            raise ValueError("direct mode on new variant outside this slot extension")
        return super().command_for_selection(spawn,choice,prior_target=prior_target)
