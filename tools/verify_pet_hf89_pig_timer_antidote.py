"""Verify later-source timer and antidote anchors, plus bounded state cases."""
import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def pin(root,path,sha):
    b=(root/path).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==sha,path
    return b
def main():
    o=json.loads((ROOT/"evidence/asset-comparison/HF89-pig-timer-antidote-comparison-r1.json").read_bytes())
    prior=json.loads(pin(ROOT,o["prior"]["path"],o["prior"]["blob"]))
    assert prior["comparison"]["commit"]==o["comparison"]["commit"]
    assert [x["skill_id"] for x in prior["rows"]]==[625,631,635]
    lines={p:pin(ROOT/"comparison",p,s).splitlines() for p,s in o["comparison"]["git_blobs"].items()}
    def check(path,a,b,*tokens):
        v=b"".join(lines[path][a-1:b]).replace(b" ",b"").replace(b"\t",b"")
        for t in tokens: assert t.encode().replace(b" ",b"") in v,(path,a,b,t)
    net="gmsv/src/net.c"; item="gmsv/src/item/item_event.c"; bi="gmsv/src/battle/battle_item.c"; bm="gmsv/src/battle/battle_magic.c"
    check(net,1725,1734,"CONNECT_SysEvent_Loop","static time_t checkT2=0","NowTimes = time(NULL)")
    check(net,1907,1929,"/*if(","CHAR_BECOMEPIG ) - 10","}*/")
    check(net,1968,2000,"checkT2 != NowTimes","( checkT2 ) <= NowTimes","checkT2 = time( NULL )","Connect[ i ].use","i != acfd","CHAR_CHECKINDEX","CHAR_BECOMEPIG ) > -1","CHAR_BECOMEPIG ) - 1 ) <= 0","CHAR_BECOMEPIG, 0","CHAR_WORKBATTLEMODE ) == BATTLE_CHARMODE_NONE","CHAR_BECOMEPIG, -1","CHAR_BECOMEPIG ) - 1","CHAR_complianceParameter","CHAR_sendCToArroundCharacter","CHAR_send_P_StatusString","CHAR_talkToCli")
    check(item,685,706,"_ITEM_UNBECOMEPIG","strstr( arg,","CHAR_BECOMEPIG ) > -1","CHAR_BECOMEPIG, -1","CHAR_DelItemMess","CHAR_complianceParameter","return;")
    check(bi,236,304,"ITEM_useRecovery_Battle","BD_KIND_UNBECOMEPIG","HealedEffect = 100608","BATTLE_MultiRecovery")
    check(bi,304,323,"BATTLE_MultiRecovery","CHAR_DelItemMess")
    check(bm,319,331,"case BD_KIND_UNBECOMEPIG","CHAR_BECOMEPIG ) > -1","CHAR_BECOMEPIG, -1","CHAR_BASEIMAGENUMBER","CHAR_BASEBASEIMAGENUMBER","CHAR_complianceParameter")
    def tick(n,battle):
        if n < 0:return n
        if n-1<=0:return 0 if battle else -1
        return n-1
    assert o["timer"]["conditional_cases"]==[dict(before=n,in_battle=b,after=tick(n,b)) for n in (-1,0,1,2,60) for b in (False,True)]
    assert o["timer"]["catch_up_for_skipped_seconds"] is False
    assert o["antidote"]["field"]["delete_item_only_when_active"] and o["antidote"]["battle"]["delete_after_recovery_call_even_if_no_active_target"]
    assert o["summary"]==dict(skills=2,source_blobs=5,newly_traced_source_blobs=4,conditional_cases=10,new_original_bytes=0,official_closures=0)
    assert not o["comparison"]["runtime_executed"] and not o["original_assets_published"]
    print("PET_HF89_PIG_TIMER_ANTIDOTE_PASS; 10 conditional states; no original runtime")
if __name__=="__main__":main()
