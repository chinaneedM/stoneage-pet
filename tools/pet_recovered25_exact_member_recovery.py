"""Reacquire an exact independently extractable preserved member.

Only the already accepted header and compressed extent are downloaded.
The historical whole-archive SHA is provenance, NOT a new full-archive
verification. The original bytes remain in ephemeral runner storage.
"""
import hashlib,json,struct,subprocess,zlib
from pathlib import Path
from tools.stoneage_native_album_source_r36 import fetcher_factory,isolated_rar,PARTS

ARCHIVE_SHA="d71e2e6766e8eac9f3fd1a8d3ab910b4b903daaf5f26f4077f07660d0102faa5"
WITNESS={
    "target":"gmsv/gmsv.exe","header_offset":359906866,"header_bytes":154,
    "packed_bytes":605893,"unpacked_bytes":1897867,
    "header_sha256":"8b8d28fb487f54d93d335caeb385bfb7239b467288087ceca434ffcf29716dea",
    "packed_sha256":"330634f8ca453ba7c60ba2df0c474a6fc6aa95d2c126586e1b61a1206d79ce05",
    "member_crc32":1848751674,
    "member_sha256":"d5b08dbcbf9e8736ba8598e38e5901f123d2bff544a9cae53a9ff88ce1971e00"
}
def sha(b):return hashlib.sha256(b).hexdigest()
def validate_extent(blob,w=WITNESS):
    assert len(blob)==w["header_bytes"]+w["packed_bytes"]
    h,p=blob[:w["header_bytes"]],blob[w["header_bytes"]:]
    assert sha(h)==w["header_sha256"] and sha(p)==w["packed_sha256"]
    crc,kind,flags,size=struct.unpack_from("<HBHH",h)
    assert kind==0x74 and size==len(h) and not flags&(1|2|4|16)
    assert zlib.crc32(h[2:])&65535==crc
    assert struct.unpack_from("<I",h,7)[0]==len(p)
    assert struct.unpack_from("<I",h,11)[0]==w["unpacked_bytes"]
    assert struct.unpack_from("<I",h,16)[0]==w["member_crc32"]
    return h,p,flags

def validate_member(raw,w=WITNESS):
    assert len(raw)==w["unpacked_bytes"] and sha(raw)==w["member_sha256"]
    assert zlib.crc32(raw)&0xffffffff==w["member_crc32"]

def acquire(work):
    work=Path(work);work.mkdir(parents=True,exist_ok=True)
    assert PARTS==[("ev7l29fw77891go",209715200),("ytaa168o5jih0lx",151539980)]
    start=WITNESS["header_offset"]-PARTS[0][1];end=start+WITNESS["header_bytes"]+WITNESS["packed_bytes"]-1
    assert 0<=start<=end<PARTS[1][1]
    fetch,pages=fetcher_factory()
    blob=fetch(1,start,end)
    h,p,flags=validate_extent(blob)
    carrier=work/"isolated-member.rar";carrier.write_bytes(isolated_rar(h,p,flags))
    dst=work/"member";dst.mkdir()
    proc=subprocess.run(["unar","-f","-o",str(dst),str(carrier)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90)
    assert proc.returncode==0,proc.returncode
    files=[v for v in dst.rglob("*") if v.is_file()]
    assert len(files)==1 and files[0].name.lower()=="gmsv.exe"
    raw=files[0].read_bytes();validate_member(raw)
    receipt={"schema":"stoneage.pet.exact_preserved_member_recovery.r1","historical_archive_sha256":ARCHIVE_SHA,
        "full_archive_verified_this_run":False,"member_verified":True,"witness":WITNESS,
        "part":2,"range_start":start,"range_end":end,"range_bytes":len(blob),
        "extent_sha256":sha(blob),"pages":pages,"header_flags":flags,
        "scope":"Exact accepted compressed/header/member bytes; no new whole archive identity claim."}
    return files[0],receipt
