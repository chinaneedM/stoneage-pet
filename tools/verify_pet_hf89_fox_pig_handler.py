"""Replay exact later-source anchors and saved skill fingerprints; no original runtime."""
import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/"comparison"
def raw_pin(root,path,sha):
    b=(root/path).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==sha,path
    return b
def main():
    o=json.loads((ROOT/"evidence/asset-comparison/HF89-fox-pig-comparison-handler-r1.json").read_bytes())
    for path,sha in o["pet_pins"].items(): raw_pin(ROOT,path,sha)
    source={p:raw_pin(SRC,p,sha).splitlines() for p,sha in o["comparison"]["git_blobs"].items()}
    prior={x["skill_id"]:x for x in json.loads((ROOT/"evidence/asset-comparison/HF89-eight-special-skill-effect-context-r1.json").read_bytes())["rows"]}
    opt={x["skill_id"]:x for x in json.loads((ROOT/"evidence/asset-comparison/MIXED25-special-skill-option-projection.json").read_bytes())["rows"]}
    for x in o["rows"]:
        i=x["skill_id"];q=opt[i]
        assert x["name"]==prior[i]["name"] and x["prior_documentary_grade"]==prior[i]["grade"]
        assert x["definition_sha256"]==q["definition_row_sha256"] and x["callback"]==q["callback"]
        assert (x["saved_option_sha256"],x["saved_option_bytes"])==(q["option"]["sha256"],q["option"]["bytes"])
        assert x["configured_templates"]==[p["template_id"] for p in q["configured_positions"]]
        assert not x["official_runtime_verified"] and not x["official_birth_skill_verified"]
    assert [x["skill_id"] for x in o["rows"]]==[625,631,635]
    assert opt[631]["option"]["sha256"]!=opt[635]["option"]["sha256"]
    def check(path,a,b,*tokens):
        s=b"".join(source[path][a-1:b]).replace(b" ",b"").replace(b"\t",b"")
        for token in tokens: assert token.encode().replace(b" ",b"") in s,(path,a,b,token)
    battle="gmsv/src/battle/battle.c";pet="gmsv/src/battle/pet_skill.c";v="gmsv/src/include/version.h"
    check(v,300,330,"#define _PETSKILL_BECOMEFOX","#define _PETSKILL_BECOMEPIG")
    check(pet,2276,2297,"BATTLE_COM_S_BECOMEFOX","BATTLE_COM_S_BECOMEPIG","CHAR_SETWORKINT_LOW")
    check(battle,7665,7679,"BATTLE_RET_MISS","BATTLE_RET_DODGE","BATTLE_RET_ALLGUARD","BATTLE_RET_ARRANGE","rand()%100 < 31","!= CHAR_TYPEPLAYER","CHAR_WORK_PETFLG","CHAR_BECOMEPIG) == -1")
    check(battle,7680,7696,"CHAR_WORKFOXROUND, pBattle->turn","CHAR_BASEIMAGENUMBER, 101749")
    check(battle,7196,7203,"CHAR_WORKFIXSTR)*0.8","CHAR_WORKFIXTOUGH)*0.8","CHAR_WORKFIXDEX)*0.8")
    check(battle,6956,6971,"COM == BATTLE_COM_ATTACK","COM == BATTLE_COM_GUARD","COM == BATTLE_COM_NONE")
    check(battle,8573,8598,"pBattle->turn - CHAR_getWorkInt( charaindex, CHAR_WORKFOXROUND) > 2","CHAR_WORKFOXROUND, -1")
    check(battle,1156,1166,"CHAR_WORKFOXROUND, -1")
    check(battle,7697,7707,"== CHAR_TYPEPLAYER","BATTLE_CheckSameSide( charaindex, defNo) != 1","< 2000000000")
    check(battle,7710,7721,'if( pszOption == "\\0")','sscanf( pszOption, "%d %d %d", &petrate, &pettime, &pigbbi)','petrate = 100, pettime = 60, pigbbi = 100250','rand()%100 < petrate')
    check(battle,7732,7741,"if( compute == -1 )","pettime + 1 + compute","pettime + compute")
    check(battle,8599,8615,"CHAR_BECOMEPIG) > -1","CHAR_BECOMEPIG) > 0")
    check(battle,1167,1176,"CHAR_BECOMEPIG) > -1","CHAR_BECOMEPIG_BBI")
    check("gmsv/src/char/char.c",1573,1582,"CHAR_BECOMEPIG) > -1","CHAR_BECOMEPIG_BBI")
    check(battle,6972,6993,*["COM == BATTLE_COM_"+x for x in o["pig"]["allowed_commands"]])
    assert o["fox"]["rng_predicate"]=="rand()%100 < 31"
    assert o["pig"]["fallback"]==dict(rate_threshold=100,seconds=60,graphic=100250)
    assert o["summary"]==dict(skills=3,configured_templates=sum(len(x["configured_templates"]) for x in o["rows"]),comparison_handlers=2,source_blobs=4,option_pointer_defects=1,new_original_bytes=0,new_official_closures=0)
    assert not o["comparison"]["runtime_executed"] and not o["original_assets_published"]
    print("PET_HF89_FOX_PIG_STATIC_HANDLER_PASS; no original runtime")
if __name__=="__main__":main()
