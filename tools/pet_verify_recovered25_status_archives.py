"""Read-only verification of exact derived archive custody."""
import hashlib, io, json, zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
MANIFEST=ROOT/"evidence/source-screen/recovered25-status-derived-archives/manifest.json"
def verify():
    m=json.loads(MANIFEST.read_text())
    assert m["schema"]=="stoneage.pet.recovered25.status_derived_archive_manifest.r1"
    assert len(m["archives"])==14
    paths=set()
    for r in m["archives"]:
        p=ROOT/r["path"]
        assert p.parent==MANIFEST.parent and p.suffix==".zip" and p not in paths
        paths.add(p)
        raw=p.read_bytes()
        assert len(raw)==r["zip_size"] and hashlib.sha256(raw).hexdigest()==r["zip_sha256"]
        assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==r["git_blob"]
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            assert z.namelist()==[r["member"]] and r["member"].endswith(".json")
            b=z.read(r["member"])
        assert len(b)==r["member_size"] and hashlib.sha256(b).hexdigest()==r["member_sha256"]
        assert isinstance(json.loads(b),dict)
        print("ARCHIVE_VERIFIED",r["artifact_id"],p.name,len(raw),r["git_blob"],flush=True)
    return len(paths)
if __name__=="__main__":
    assert verify()==14
