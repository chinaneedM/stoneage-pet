"""Verify conditional first-route direct-spawn envelopes, not retail capture."""
import argparse,hashlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
GOV=ROOT/"governance"
def load():
    return json.loads((ROOT/"evidence/asset-comparison/HF17-nonlevel1-direct-spawn-conditional-panels-r1.json").read_bytes())
def query(o,template=None,name=None,level1="any"):
    rows=[r for r in o["rows"] if (template is None or r["template_id"]==template)
          and (name is None or r["name"]==name)
          and (level1=="any" or bool(r["separate_first_level1_route"])==(level1=="present"))]
    return {"scope":o["scope"],"level1_route_crosscheck":o["level1_route_crosscheck"],"results":rows}
def verify_same_source(o):
    import re
    src=ROOT/"comparison"
    x=o["same_source_coefficient_crosscheck"]
    assert x["repository"]=="gavinlinasd/StoneAge"
    assert x["commit"]=="1f90cb6cb57c1df70f39cde77a5a8ccd98b66c56"
    files={}
    for path,sha in x["source_pins"].items():
        raw=(src/path).read_bytes()
        assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\\0"+raw).hexdigest()==sha,path
        files[path]=raw
    c=files["gmsv/src/char/enemy.c"]
    header=files["gmsv/src/include/enemy.h"]
    setup=files["gmsv/setup.cf"]
    assert re.search(rb"(?m)^enemybasefile=\\./data/enemybase1\\.txt\\s*$",setup)
    assert re.search(rb"enum\\s*\\{\\s*E_T_NAME,\\s*E_T_ATOMFIXNAME1,\\s*E_T_ATOMFIXNAME2,\\s*E_T_ATOMFIXNAME3,\\s*E_T_ATOMFIXNAME4,\\s*E_T_ATOMFIXNAME5,\\s*E_T_DATACHARNUM,",header)
    assert re.search(rb"enum\\s*\\{\\s*E_T_TEMPNO,\\s*E_T_INITNUM,\\s*E_T_LVUPPOINT,\\s*E_T_BASEVITAL,\\s*E_T_BASESTR,\\s*E_T_BASETGH,\\s*E_T_BASEDEX,",header)
    assert re.search(rb"ENEMYTEMP_STARTINTNUM\\s+\\(E_T_DATACHARNUM\\+1\\)",c)
    assert re.search(rb"ENEMYTEMP_setInt\\(\\s*enemytemp_readlen,\\s*i - ENEMYTEMP_STARTINTNUM,\\s*atoi\\( token\\)\\)",c)
    assert re.search(rb"ENEMYTEMP_initEnemy\\( getEnemyBasefile\\(\\)\\)",c)
    assert re.search(rb"\\( level -1\\)\\*ET_PAR\\( E_T_LVUPPOINT\\)\\+ ET_PAR\\(E_T_INITNUM\\)",c)
    for field in (b"VITAL",b"STR",b"TGH",b"DEX"):
        assert re.search(rb"tp\\[E_T_BASE"+field+rb"\\] \\+= RAND\\( 0, 4 \\) - 2;",c)
    assert b"for( i = 0; i < 10; i ++ )" in c
    assert x["field_ordinals_one_based"]==dict(template_id=7,initnum=8,lvup_literal=9,base=[10,11,12,13])
    byid={}
    for i,line in enumerate(files["gmsv/data/enemybase1.txt"].split(b"\\n"),1):
        t=line.rstrip(b"\\r").split(b",")
        if len(t)>=13 and t[6].isdigit():
            byid.setdefault(int(t[6]),[]).append((i,t))
    actual=[]
    for row in o["rows"]:
        [(i,t)]=byid[row["template_id"]]
        actual.append(i)
        assert int(t[7])==row["initnum"] and t[8]==row["lvup_literal"].encode("ascii")==b"4.50"
        assert list(map(int,t[9:13]))==row["base"]
        assert int(re.match(rb"[+-]?\\d+",t[8]).group())==row["assumed_integer_lvup_point"]==4
    assert actual==x["source_line_positions"] and len(set(actual))==x["matched_rows"]==187
    assert x["literal"]=="4.50" and x["integer_coefficient"]==4 and x["parser"]=="atoi"
    assert x["official_closures"]==0
    print("HF17_SAME_SOURCE_COEFFICIENT_PASS 187 configured rows; later comparison only")
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--query",action="store_true",help="Read saved conditional evidence without running source replay")
    p.add_argument("--template",type=int)
    p.add_argument("--name")
    p.add_argument("--level1",choices=("any","present","absent"),default="any")
    a=p.parse_args()
    o=load()
    if a.query:
        print(json.dumps(query(o,a.template,a.name,a.level1),ensure_ascii=False,indent=2))
        return
    if a.template is not None or a.name is not None or a.level1!="any":
        p.error("filters require --query")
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
        assert r["separate_level1_reference_count"]==q["lv1_positive_reference_count"]
        assert r["separate_first_level1_route"]==q["first_lv1_route"]
        assert bool(q["first_lv1_route"])==(q["lv1_positive_reference_count"]>0)
        if q["first_lv1_route"]:
            assert q["first_lv1_route"]["level"][0]==1
        assert not r["official_capture_verified"] and not r["official_birth_stats_verified"]
    assert o["summary"]==dict(template_positions=187,fixed_level_routes=sum(r["level"][0]==r["level"][1] for r in o["rows"]),variable_level_routes=sum(r["level"][0]!=r["level"][1] for r in o["rows"]),min_level=2,max_level=120,level1_prior_marginal_replays=187,allocations_per_offset_extreme=286,official_closures=0)
    present=query(o,level1="present")["results"]
    absent=query(o,level1="absent")["results"]
    assert len(present)==135 and len(absent)==52
    assert len({r["template_id"] for r in present+absent})==187
    assert sum(r["separate_first_level1_route"]["level"][1]==1 for r in present)==125
    assert o["level1_route_crosscheck"]==dict(source_blob=o["governance_pins"]["research/pets/PET-HIGH-FIRST-17-COMPARISON-SKILL-ENCOUNTER-R1.json"],scope="Saved comparison first level-one positive reference, separate from first positive reference. Null means no level-one positive reference in selected report only, not impossibility or verified actual capture.",with_level1_reference=135,without_level1_reference=52,first_level1_fixed=125,first_level1_variable=10,official_capture_verified=False)
    assert query(o,template=2)["results"][0]["separate_first_level1_route"]["level"]==[1,3]
    assert not query(o,template=2,level1="absent")["results"]
    assert not query(o,template=2,name="wrong")["results"]
    assert not query(o,template=-1)["results"]
    verify_same_source(o)
    assert not o["original_assets_published"]
    print("PET_HF17_NONLEVEL1_SPAWN_PASS 187 conditional route envelopes; no official closure")
if __name__=="__main__":main()
