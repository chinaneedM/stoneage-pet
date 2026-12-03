"""Offline cross-repository verification of existing saved magic evidence."""
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def pin(root,path,digest):
    raw=(root/path).read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()==digest,path
    return raw.decode("utf-8")

def row(text,line,prefix):
    s=text.splitlines()[line-1]
    assert s.startswith(prefix)
    return dict(x.split("=",1) for x in s.split("|")[1:])

def main():
    d=json.loads(pin(ROOT,"evidence/asset-comparison/MIXED25-combined-magic-reference-links.json","db9bf788e1867f4006df95aef810a66977f23ac4"))
    data={k:pin(ROOT/"governance",v["path"],v["git_blob"]) for k,v in d["inputs"].items()}
    c=json.loads(pin(ROOT,d["compound"]["path"],d["compound"]["git_blob"]))
    assert "DATA_SHA256|file=petskill|sha256="+d["source_hashes"]["petskill"] in data["skill"]
    for k in ("magic","status"):
        assert "DATA_SHA256|file=magic|sha256="+d["source_hashes"]["magic"] in data[k]
    assert d["source_hashes"]["archive"] in data["workflow"]
    old={x["skill_id"]:x for x in c["rows"]}
    ids=set()
    for link in d["links"]:
        s=row(data["skill"],link["prior_skill_report_line"],"COMBINED_ROW|")
        x=old[link["skill_id"]]
        assert int(s["id"])==link["skill_id"]
        assert s["option_sha256"]==link["option_sha256"]==x["projection"]["option_sha256"]
        assert [int(i) for i in s["magic_ids"].split(",")]==link["magic_ids"]==x["projection"]["combined"]["candidate_spell_ids"]
        assert link["configured_positions"]==x["configured_positions"]
        assert link["official_runtime_verified"] is False
        ids.update(link["magic_ids"])
    assert {x["skill_id"] for x in d["links"]}=={627,632,637}
    assert ids=={21,61,139,159,169,179,189,240}=={x["id"] for x in d["definitions"]}
    count=0
    for x in d["definitions"]:
        m=row(data["magic"],x["prior_magic_report_line"],"COMBINED_MAGIC_ROW|")
        assert int(m["id"])==x["id"] and m["function"]==x["callback"]
        assert m["function_sha256"]==x["callback_sha256"] and m["option_sha256"]==x["option_sha256"]
        for k in ("field","target","target_deadflg","option_bytes"):
            assert int(m[k])==x[k]
        if x["conditional_recovery"] is not None:
            assert x["id"]==21 and x["conditional_recovery"]=={"power":100,"percent":False}
            assert "DERIVED_POSITIVE_RECOVERY|id=21|power=100|percent=0" in data["magic"]
        expected=[l for l in data["status"].splitlines() if l.startswith("ACTUAL|") and f"|magic_id={x['id']}|" in l]
        assert len(expected)==len(x["conditional_status_matrix"])
        for v in x["conditional_status_matrix"]:
            a=row(data["status"],v["line"],"ACTUAL|")
            assert int(a["magic_id"])==x["id"]
            for k in ("profile","charset","domain","reason"):
                assert a.get(k)==v[k]
            assert (None if "accepted" not in a else a["accepted"]=="1")==v["accepted"]
            for k in ("status","turn","success"):
                assert (None if a.get(k) in (None,"None") else int(a[k]))==v[k]
            count+=1
        assert x["official_runtime_verified"] is False
    assert count==42 and d["summary"]["conditional_status_outcomes"]==42
    assert d["summary"]["new_source_bytes"]==d["summary"]["new_magic_definitions"]==d["summary"]["official_closures"]==0
    print("PET_COMBINED_MAGIC_LINKS_PASS 3 skills; 5 configured positions; 8 existing definitions; 42 conditional outcomes")

if __name__=="__main__":
    main()
