"""Verify the persisted bounded operator readback metadata; no network retry."""
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(path,blob):
    raw=(ROOT/path).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,path
    return json.loads(raw)
def main():
    r=json.loads((ROOT/"evidence/asset-comparison/HF46-dadi-residual-operator-readback-r1.json").read_bytes())
    p=load(r["plan"]["path"],r["plan"]["blob"])
    old=load(p["prior"]["path"],p["prior"]["blob"])
    s=r["readback"]
    assert s["status"]=="PINNED_BYTES_AND_POSITIONS_VERIFIED"
    assert s["source_sha256"]==p["operator_prior"]["expected_sha256"]
    assert s["attempts"]==[dict(requested=p["operator_prior"]["url"],resolved=p["operator_prior"]["url"],status=200,bytes=p["operator_prior"]["expected_bytes"],sha256=s["source_sha256"])]
    assert s["encoding"]=="utf-8-sig"
    assert [{k:x[k] for k in ("template_id","name","row_sha256")} for x in r["rows"]]==p["targets"]
    routes={797:(170,"哥斯哥斯-庫塔伊洞窟地下3~4樓"),809:(194,"瑞里西爾-斯洛克洞窟第六層"),822:(225,"諾克斯-薩伊那斯SOT C路線獎品"),1140:(228,"美拉-夕姬與洛林任務")}
    names={130:274,131:275,132:276,1075:265,1076:266,1099:239,1103:240}
    absent={116,135,136,147}
    for x in r["rows"]:
        t=x["template_id"]
        assert x["retain_residual"] and not x["official_acquisition_verified"] and not x["same_deployment_verified"]
        if t in routes:
            pos,literal=routes[t]
            assert len(x["name_positions"])==1 and x["name_positions"][0]["position"]==pos and x["name_positions"][0]["literal"]==literal
            assert x["qualification"]=="OPERATOR_NAMED_ROUTE_CONTEXT_NOT_TEMPLATE_IDENTITY"
        elif t in names:
            assert len(x["name_positions"])==1 and x["name_positions"][0]["position"]==names[t] and x["name_positions"][0]["literal"]==x["name"]
            assert x["qualification"]=="OPERATOR_NAME_ONLY_NO_ROUTE"
        else:
            assert t in absent and x["name_positions"]==[] and x["qualification"]=="EXACT_NAME_NOT_FOUND_NOT_ABSENCE_PROOF"
    assert old["summary"]["cumulative_links"]==80 and len(old["residual"])==22
    assert r["summary"]==dict(targets=15,exact_name_positions=11,explicit_named_routes=4,name_only=7,exact_name_not_found=4,historical_cohort=102,qualified_index_links=80,residual=22,new_qualified_index_links=0,official_closures=0,new_independent_sources=0)
    assert not r["execution"]["artifact"]["zip_download_independently_verified"]
    assert r["original_assets_published"] is False
    print("PET_HF46_DADI_RESIDUAL_OPERATOR_READBACK_PASS")
if __name__=="__main__":
    main()
