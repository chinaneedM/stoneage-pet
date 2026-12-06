"""Verify conditional first-route direct-spawn envelopes, not retail capture."""
import hashlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
GOV=ROOT/"governance"
def main():
    o=json.loads((ROOT/"evidence/asset-comparison/HF17-nonlevel1-direct-spawn-conditional-panels-r1.json").read_bytes())
    for path,sha in o["governance_pins"].items():
        raw=(GOV/path).read_bytes()
        assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==sha,path
    sys.path.insert(0,str(GOV))
    from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
    from tools.stoneage_pet_growth_model import project_pet_birth
    m={x["template_id"]:(i,x) for i,x in enumerate(json.loads((GOV/"research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json").read_bytes())["pet_flag_1_field_projections"])}
    routes=json.loads((GOV/"research/pets/PET-HIGH-FIRST-17-COMPARISON-SKILL-ENCOUNTER-R1.json").read_bytes())["rows"]
    birth={x["template_id"]:x for x in json.loads((GOV/"research/pets/PET-HIGH-FIRST-16-TW75-CONDITIONAL-BIRTH-GROWTH-R1.json").read_bytes())["rows"]}
    allocations=[(a,b,c,10-a-b-c) for a in range(11) for b in range(11-a) for c in range(11-a-b)]
    assert len(allocations)==286
    def bounds(x,level):
        panels=[]
        for counts in allocations:
            rolls=tuple(k for k,n in enumerate(counts) for _ in range(n))
            for d in (-2,2):
                core=project_pet_birth(template_base=x["base"],init_num=x["initnum"],lvup_point=4,level=level,offsets=(d,)*4,birth_rolls=rolls)
                p=project_pet_source_base_panel(core.internal_stats)
                panels.append((p.max_hp,p.attack,p.defense,p.quick))
        return [[min(y[k] for y in panels),max(y[k] for y in panels)] for k in range(4)]
    wanted=[(i,x) for i,x in enumerate(routes) if x["first_route"] and x["first_route"]["level"][0]>1 and x["comparison_status"]=="EXACT_NONNAME_50_FIELD_TAIL"]
    assert len(wanted)==len(o["rows"])==187
    for r,(i,q) in zip(o["rows"],wanted):
        p,x=m[q["template_id"]];f=q["first_route"]
        assert r["route_position"]==i and r["master_position"]==p
        assert all(r[k]==x[k] for k in ("template_id","name","row_sha256","initnum","base","lvup_literal"))
        assert r["enemy_id"]==f["enemy_id"] and r["floor"]==f["floor"] and r["level"]==f["level"]
        assert x["lvup_literal"]=="4.50" and r["assumed_integer_lvup_point"]==4 and all(2<=v<=253 for v in x["base"])
        assert 1<f["level"][0]<=f["level"][1]
        low,high=f["level"]
        a,b,c=bounds(x,1),bounds(x,low),bounds(x,high)
        assert a==r["level1_baseline"]==birth[x["template_id"]]["level1_unmodified_work_panel_marginal_ranges"]
        assert b==r["lower_level_bounds"] and c==r["upper_level_bounds"]
        assert r["route_level_interval_envelope"]==[[u[0],v[1]] for u,v in zip(b,c)]
        assert not r["official_capture_verified"] and not r["official_birth_stats_verified"]
    assert o["summary"]==dict(template_positions=187,fixed_level_routes=sum(r["level"][0]==r["level"][1] for r in o["rows"]),variable_level_routes=sum(r["level"][0]!=r["level"][1] for r in o["rows"]),min_level=2,max_level=120,level1_prior_marginal_replays=187,allocations_per_offset_extreme=286,official_closures=0)
    assert not o["original_assets_published"]
    print("PET_HF17_NONLEVEL1_SPAWN_PASS 187 conditional route envelopes; no official closure")
if __name__=="__main__":main()
