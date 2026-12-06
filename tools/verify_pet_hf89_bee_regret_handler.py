"""Check later attack handlers against exact source and saved option projections."""
import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def pin(root,path,sha):
    b=(root/path).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==sha,path
    return b
def main():
    o=json.loads((ROOT/"evidence/asset-comparison/HF89-bee-regret-comparison-handler-r1.json").read_bytes())
    for p,s in o["pet_pins"].items():pin(ROOT,p,s)
    opt={x["skill_id"]:x for x in json.loads((ROOT/"evidence/asset-comparison/MIXED25-compound-skill-option-projection.json").read_bytes())["rows"]}
    ctx={x["skill_id"]:x for x in json.loads((ROOT/"evidence/asset-comparison/HF89-eight-special-skill-effect-context-r1.json").read_bytes())["rows"]}
    for x in o["rows"]:
        a=opt[x["skill_id"]]
        assert x["definition_sha256"]==a["definition_row_sha256"]
        assert x["configured_templates"]==[p["template_id"] for p in a["configured_positions"]]
        assert x["saved_option_sha256"]==a["projection"]["option_sha256"]
        assert x["prior_documentary_grade"]==ctx[x["skill_id"]]["grade"]
        assert not x["official_runtime_verified"]
    p=opt[638]["projection"]; f={x["index"]:x for x in p["pipe_fields"]}
    b=o["bee"]; z=o["regret"]
    assert (f[1]["numeric"],f[2]["numeric"],f[4]["numeric"],f[5]["numeric"])==(5,4,1,30)
    assert (b["saved_type"],b["saved_object_count"],b["saved_turn_counter"],b["saved_hit_offset"])==(5,4,1,30)
    assert f[3]["sha256_utf8"]==b["status_field"]["sha256_utf8"]==hashlib.sha256(b["status_field"]["matched_label"].encode()).hexdigest()
    assert b["status_field"]["matched_label"]=="麻"
    assert p["battle_model"]["field6_modifiers"][0]["value"]==b["saved_attack_modifier_percent"]==-30
    assert opt[640]["projection"]["marker_values"]=={"attack_pct":30} and z["saved_defense_modifier"] is None
    lines={p:pin(ROOT/"comparison",p,s).splitlines() for p,s in o["comparison"]["git_blobs"].items()}
    def check(path,a,b,*tokens):
        v=b"".join(lines[path][a-1:b]).replace(b" ",b"").replace(b"\t",b"")
        for t in tokens:assert t.encode().replace(b" ",b"") in v,(path,a,b,t)
    ps="gmsv/src/battle/pet_skill.c";be="gmsv/src/battle/battle_event.c";bc="gmsv/src/battle/battle.c"
    check(ps,2320,2378,"iType = atoi(szData)","iObjectNum = atoi(szData)","CHAR_WORKATTACKPOWER","iValue += (int)(iValue * fPer)","CHAR_SETWORKINT_LOW","CHAR_SETWORKINT_HIGH")
    check(be,9781,9921,"strncmp(szData,aszStatus[i],2)","iTurn = atoi(szData)","iEffectHit = atoi(szData)","if(iObjectNum >= i)","iToList[RAND(0,i0-1)]","if(iType & 0x00000001)")
    check(be,9637,9780,"if(!BATTLE_TargetCheck","iType & 0x00000004","iDamage > 0 && BATTLE_StatusAttackCheck","StatusTbl[iEffect],iTurn")
    check(be,4937,5036,"StatusTbl[i] ) > 0","status == BATTLE_ST_PARALYSIS","per = 20","per -= CHAR_getWorkInt( defindex, RegTbl[status] )","RAND( 1, 100 ) < per")
    assert b["planned_attack_calls_for_positive_initial_target_count"]==[dict(initial_targets=i,planned_calls=max(4,i)) for i in range(1,11)]
    assert b["saved_offset_used_in_paralysis"] is False
    check(ps,2083,2110,"CHAR_WORKFIXSTR","CHAR_WORKFIXTOUGH","CHAR_WORKATTACKPOWER","CHAR_WORKDEFENCEPOWER","BATTLE_COM_S_REGRET")
    check(bc,8209,8238,"defNo >= 15 && defNo < 20","defNo >= 5 && defNo < 10","defNo2 = defNo - 5","BATTLE_COM_S_REGRET2")
    check(be,1171,1178,"defense = CHAR_getWorkInt(defindex,CHAR_WORKFIXTOUGH)")
    check(be,1582,1588,"(*pDamage) = (*pDamage)*0.8")
    check(be,6834,6875,"int img2=0,Success=0","int Success;","PROFESSION_BATTLE_StatusAttackCheck","StatusTbl[12], 2")
    assert z["secondary_status_success_initial"] is None
    assert o["summary"]==dict(skills=2,configured_templates=3,source_blobs=3,newly_traced_source_blobs=1,hash_matched_status_labels=1,conditional_target_counts=10,official_closures=0)
    assert not o["comparison"]["runtime_executed"] and not o["original_assets_published"]
    print("PET_HF89_BEE_REGRET_STATIC_HANDLER_PASS; no original runtime")
if __name__=="__main__":main()
