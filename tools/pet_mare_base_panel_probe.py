"""Verify new source fingerprints and independently replay bounded arithmetic."""
import hashlib
import json
import re
import subprocess
import tempfile
import urllib.request
from pathlib import Path
root=Path(__file__).resolve().parents[1]
r=json.loads((root/"evidence/source-screen/descendant-mare-base-panel-growth.json").read_text())
source=r["source"]
data={}
for f in source["files"]:
    url=f"https://raw.githubusercontent.com/{source['repo']}/{source['commit']}/{f['path']}"
    with urllib.request.urlopen(url,timeout=25) as response:
        raw=response.read(f["size"]+1)
    digest=hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()
    assert len(raw)==f["size"] and digest==f["blob"],(f["path"],len(raw),digest)
    print("SOURCE_PASS",f["path"],len(raw),digest)
    data[f["path"]]=re.sub(rb"\s+",b"",raw)
char=data["gmsv/src/char/char.c"]
growth=data["gmsv/src/char/char_data.c"]
item=data["gmsv/src/item/item.c"]
for s in [
    b"CHAR_getInt(index,CHAR_DEX)*0.01",
    b"CHAR_getInt(index,CHAR_TOUGH)*0.01*0.1",
    b"CHAR_getInt(index,CHAR_VITAL)*0.01*0.1",
    b"CHAR_getInt(index,CHAR_DEX)*0.01*0.05",
    b"CHAR_getInt(index,CHAR_VITAL)*4+CHAR_getInt(index,CHAR_STR)*1+CHAR_getInt(index,CHAR_TOUGH)*1+CHAR_getInt(index,CHAR_DEX)*1",
    b"CHAR_initcharWorkInt(index);ITEM_equipEffect(index);",
    b"Other_DefcharWorkInt(index);"
]:
    assert s in char,s
for s in [
    b"{450,500},{470,520},{490,540},{510,560},{530,580},{550,600}",
    b"Param[RAND(0,3)]+=1.0;",
    b"fRand=(float)RAND(RankRandTbl[petrank].min,RankRandTbl[petrank].max)*0.01;",
    b"vital=(float)vital*fRand+Param[0]*fRand;",
    b"str=(float)str*fRand+Param[1]*fRand;",
    b"tgh=(float)tgh*fRand+Param[2]*fRand;",
    b"dex=(float)dex*fRand+Param[3]*fRand;",
    b"level>=CHAR_getInt(charaindex,CHAR_LIMITLEVEL)&&CHAR_getInt(charaindex,CHAR_LIMITLEVEL)>0"
]:
    assert s in growth,s
assert b"voidOther_DefcharWorkInt(intindex)" in item
assert b"voidITEM_equipEffect(intindex)" in item
with tempfile.TemporaryDirectory() as temp:
    exe=Path(temp)/"mare"
    subprocess.run(["cc","-std=c99","-O2","-ffp-contract=off",str(root/"tools/pet_mare_base_panel_replay.c"),"-o",str(exe)],check=True)
    output=subprocess.check_output([str(exe)],text=True).strip()
assert output==r["local_replay"]["stdout"],output
assert r["birth"]["enumerated_input_combinations"]==625*286
assert r["growth"]["enumerated_input_combinations"]==625*286*51
assert r["official_closures"]==0
print("REPLAY_PASS",output)
