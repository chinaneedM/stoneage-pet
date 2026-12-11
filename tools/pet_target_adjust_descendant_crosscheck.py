"""Execute exact pinned descendant C target helpers and compare shared slot model.
This is a descendant/source comparison, not recovered25 native acceptance.
"""
import argparse,hashlib,json,re,subprocess,tempfile
from pathlib import Path
from tools.stoneage_battle_round_model import _retarget_slot
SOURCES={
    "gavin":"a10380b862aee077a798fab359ea89445b98aac4fc809b51a2bc7c682c7eb602",
    "bismarck":"2346951869d2f25e854ad5390bac1bd91608d91870922d96c84d9172d3d63e18",
}
NAMES=("BATTLE_No2Index","BATTLE_TargetCheck","BATTLE_DefaultAttacker","BATTLE_TargetAdjust")
def extract(text,name):
    m=re.search(r"(?m)^int\s+"+name+r"\s*\([^;{}]*\)\s*\{",text)
    assert m,name
    depth=1;i=m.end()
    while depth and i<len(text):
        if text[i]=="{":depth+=1
        if text[i]=="}":depth-=1
        i+=1
    assert depth==0
    return text[m.start():i]
HEADER=r"""
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#define FALSE 0
#define TRUE 1
#define SIDE_OFFSET 10
#define BATTLE_ENTRY_MAX 10
#define BATTLE_CHARMODE_RESCUE 5
#define CHAR_WORKBATTLEMODE 0
#define CHAR_WORKBATTLECOM2 4
#define CHAR_HP 10
#define CHAR_ISATTACKED 1
#define CHAR_ISDIE 8
typedef struct { union { int charaindex; int char_index; }; } BATTLE_ENTRY;
typedef struct { BATTLE_ENTRY Entry[10]; } SIDE;
typedef struct { SIDE Side[2]; } BATTLE;
static BATTLE BattleArray[1];
static int valid[10], hp[10], mode[10], dead[10], attackable[10], prior, result_target;
static int draws,draw_lo,draw_hi,requested_roll,writes;
int BATTLE_CHECKINDEX(int b){return b==0;}
int BATTLE_CHECKNO(int n){return 0<=n&&n<20;}
int CHAR_CHECKINDEX(int a){return 0<=a&&a<10&&valid[a];}
int CHAR_getWorkInt(int a,int f){assert(CHAR_CHECKINDEX(a));if(f==0)return mode[a];assert(a==7&&f==4);return prior;}
int CHAR_getInt(int a,int f){assert(CHAR_CHECKINDEX(a)&&f==10);return hp[a];}
int CHAR_getFlg(int a,int f){assert(CHAR_CHECKINDEX(a));assert(f==1||f==8);return f==1?attackable[a]:dead[a];}
int CHAR_setWorkInt(int a,int f,int v){assert(a==7&&f==4);writes++;result_target=v;return 1;}
int RAND(int lo,int hi){assert(draws==0&&lo<=requested_roll&&requested_roll<=hi);draws++;draw_lo=lo;draw_hi=hi;return requested_roll;}
"""
MAIN=r"""
int main(void){
  int side,target,h,m,d,a,second,roll;
  while(scanf("%d%d%d%d%d%d%d%d",&side,&target,&h,&m,&d,&a,&second,&roll)==8){
    memset(valid,0,sizeof(valid));memset(hp,0,sizeof(hp));
    memset(mode,0,sizeof(mode));memset(dead,0,sizeof(dead));memset(attackable,0,sizeof(attackable));
    for(int s=0;s<2;s++)for(int i=0;i<10;i++)BattleArray[0].Side[s].Entry[i].charaindex=-1;
    BattleArray[0].Side[side].Entry[0].charaindex=7;
    BattleArray[0].Side[1-side].Entry[0].charaindex=8;
    if(second)BattleArray[0].Side[1-side].Entry[5].charaindex=9;
    valid[7]=valid[8]=1;valid[9]=second;hp[7]=hp[9]=100;mode[7]=mode[9]=3;
    attackable[7]=attackable[9]=1;hp[8]=h;mode[8]=m;dead[8]=d;attackable[8]=a;
    prior=target;result_target=-999;draws=writes=0;draw_lo=draw_hi=-1;requested_roll=roll;
    int r=BATTLE_TargetAdjust(0,7,side);
    printf("%d %d %d %d %d %d\n",r,result_target,writes,draws,draw_lo,draw_hi);
  }
  return 0;
}
"""
def cases():
    for side in (0,1):
        opp=(1-side)*10;own=side*10
        for key,target,h,m,d,a,second,roll in (
            ("valid",opp,100,3,0,1,1,0),
            ("hp0",opp,0,3,0,1,1,0),
            ("hp_negative",opp,-1,3,0,1,1,0),
            ("dead_flag",opp,100,3,1,1,1,0),
            ("mode0",opp,100,0,0,1,1,0),
            ("rescue",opp,100,5,0,1,1,0),
            ("not_attackable",opp,100,3,0,0,1,0),
            ("empty_first",opp+2,100,3,0,1,1,0),
            ("empty_second",opp+2,100,3,0,1,1,1),
            ("negative", -1,100,3,0,1,1,0),
            ("past_end",20,100,3,0,1,1,0),
            ("none",opp,0,3,0,1,0,0),
            ("self",own,100,3,0,1,1,0)):
            by_slot={own:None,opp:None}
            hp_by_slot={own:100,opp:h}
            if second:by_slot[opp+5]=None;hp_by_slot[opp+5]=100
            excluded=() if m not in (0,5) and not d and a else (opp,)
            eligible=[v for v in sorted(by_slot) if v//10!=side and hp_by_slot[v]>0 and v not in excluded]
            if target in by_slot and hp_by_slot[target]>0 and target not in excluded:
                expected=target;draws=0;bounds=[-1,-1]
            else:
                # This is the actual existing reconstructed selection
                # function, supplied with explicit native eligibility exclusions.
                choice=_retarget_slot(own,by_slot,hp_by_slot,roll if eligible else None,excluded_slots=excluded)
                expected=-1 if choice is None else choice
                assert expected==(eligible[roll] if eligible else -1)
                draws=int(bool(eligible));bounds=[0,len(eligible)-1] if eligible else [-1,-1]
            yield {"key":key,"side":side,"inputs":[side,target,h,m,d,a,second,roll],
                   "expected":[expected,expected,1,draws,*bounds],"excluded_slots":list(excluded)}
def derive(paths):
    scenarios=list(cases());assert len(scenarios)==26
    reports={}
    for profile,path in paths.items():
        raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==SOURCES[profile]
        source=raw.decode("latin1")
        bodies={n:extract(source,n) for n in NAMES}
        outputs={}
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);c=root/"target.c"
            c.write_bytes((HEADER+"\n"+"\n".join(bodies.values())+"\n"+MAIN).encode("latin1"))
            inp="\n".join(" ".join(map(str,v["inputs"])) for v in scenarios)+"\n"
            for opt in ("-O0","-O2"):
                exe=root/("target"+opt)
                subprocess.run(["cc","-std=gnu11",opt,"-Wall","-Wextra","-Werror",str(c),"-o",str(exe)],check=True)
                p=subprocess.run([str(exe)],input=inp,text=True,capture_output=True,check=True)
                rows=[list(map(int,v.split())) for v in p.stdout.splitlines()]
                assert len(rows)==len(scenarios)
                assert rows==[v["expected"] for v in scenarios],(profile,opt,rows)
                outputs[opt]=rows
        reports[profile]={"source_sha256":SOURCES[profile],
            "body_sha256":{n:hashlib.sha256(b.encode("latin1")).hexdigest() for n,b in bodies.items()},
            "runs":outputs}
    return {"schema":"stoneage.pet.target_adjust_descendant_crosscheck.r1","cases":scenarios,"profiles":reports,
            "case_count_per_profile_optimization":26,"passed":104,
            "scope":"Exact pinned descendant four C function bodies, controlled adapter enum/actor/battle/RAND and existing shared slot selection; no recovered25 native or production admission.",
            "native_recovered25_verified":False,"official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in SOURCES:p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(vars(a)),sort_keys=True))
