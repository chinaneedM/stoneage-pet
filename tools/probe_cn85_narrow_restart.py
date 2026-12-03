"""Recover only the authenticated CN85 table members from a later DEFLATE restart.

Tail first, one bounded request per known capture, no repeated broad downloads.
Emit checksums and source-qualified exact name/key matches, never original bytes.
"""
import hashlib
import json
from pathlib import Path
import re
import struct
import urllib.request
import zlib

ROOT = Path(__file__).resolve().parents[1]
GOV = ROOT / "governance"
CAPTURES = [
    "https://web.archive.org/web/20120508023725id_/http://download1.cinsgame.com/StoneAge.zip",
    "https://web.archive.org/web/20120113130058id_/http://download1.cinsgame.com/StoneAge.zip",
]
TOTAL = 1351371747
TAIL_START, TAIL_END = 1339450630, 1342577665
CAB_ORIGIN = 1338653609
PREFIX_START, PREFIX_END = 937247, 5131550
PREFIX_SHA = "da1cdc71a658188b4e82258fc571bb79c074cb5d7d18d3b45a12006189af3047"
RECEIPT = "evidence/asset-comparison/CN85-authenticated-installer-member-replay.json"
NATIVE = "evidence/asset-comparison/CN85-petlifetype-native-labels.json"
ALBUM = "research/pets/PET-HIGH-FIRST-124-CN85-NATIVE-ALBUM-R1.json"
PIN = {
    RECEIPT: "7f53caa8dc1463e797d4fe768d737a7c8094d3d5",
    NATIVE: "38b97556cd88d6b4577095dcbe056766fc23a991",
    ALBUM: "17a42f4de1d9e508b580c88de70bb012d7e03c9b",
}
PLAIN_HASHES = {
    "shopsellitems.bin": "fc5b308243307efec1c6c9608403d22c31d87304e614b6718ea7225d7ce4db4c",
    "activities.bin": "a6f58940a5ee1ad5435518fd123a7033d6433ac2b2d5e49b72cbd65ecafed7b4",
    "quest.bin": "5df446c2ce3472c968ec0066b1eddc41dc516748e3cfd539b005d21be4d02d76",
    "petlifetype.bin": "c5ed973f33d1dcacb264b8584336dfc5bd00da7b20083fe15d16057a1dab341d",
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load(path, repo=ROOT):
    raw = (repo / path).read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest() == PIN[path]
    return json.loads(raw)


class NoFollow(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def read_range(url, start, end):
    n = end - start + 1
    assert 0 < n <= 4194304
    info = {"url":url,"start":start,"end":end,"requested_bytes":n}
    try:
        q = urllib.request.Request(url, headers={"Range":f"bytes={start}-{end}",
            "Accept-Encoding":"identity","User-Agent":"stoneage-rebuild-archaeology/1.0"})
        with urllib.request.build_opener(NoFollow()).open(q, timeout=45) as f:
            info.update(status=f.status,content_range=f.headers.get("Content-Range"))
            if f.status != 206 or info["content_range"] != f"bytes {start}-{end}/{TOTAL}":
                info["result"] = "RANGE_NOT_HONORED"
                return info, None
            data = f.read(n+1)
        info.update(response_bytes=len(data),response_sha256=sha(data))
        if len(data)!=n:
            info["result"]="RANGE_LENGTH_MISMATCH"
            return info,None
        info["result"]="EXACT_RANGE"
        return info,data
    except (OSError,ValueError) as exc:
        info.update(result="ACCESS_ERROR",error=type(exc).__name__,detail=str(exc)[:160])
        return info,None


def extract(row, packed):
    assert row["flags"] == 4 and row["link_flags"] in (0,2)
    assert len(packed) == row["compressed_bytes"]
    if row.get("compressed_member_sha256"):
        assert sha(packed) == row["compressed_member_sha256"]
    out=bytearray()
    at=0
    while at<len(packed):
        length=struct.unpack_from("<H",packed,at)[0]
        start=at+2
        at=start+length
        assert length and at<=len(packed)
        d=zlib.decompressobj(-15)
        out.extend(d.decompress(packed[start:at]+b"\0",row["bytes"]-len(out)+1))
        assert d.eof and not d.unconsumed_tail and d.unused_data in (b"",b"\0")
        assert len(out)<=row["bytes"]
    raw=bytes(out)
    assert len(raw)==row["bytes"] and hashlib.md5(raw).hexdigest()==row["member_md5"]
    if row.get("decoded_sha256"):
        assert sha(raw)==row["decoded_sha256"]
    return raw


def tail_decode(raw, rows):
    size, inv=struct.unpack_from("<HH",raw,0)
    assert size>0 and size^inv==65535
    assert min(x["offset"] for x in rows)-CAB_ORIGIN>32768
    required=max(x["offset"]+x["compressed_bytes"] for x in rows)-CAB_ORIGIN
    d=zlib.decompressobj(-15,zdict=bytes(32768))
    d.decompress(b"\0")
    cab=d.decompress(raw,required)
    assert len(cab)==required
    return {x["name"]:extract(x,cab[x["offset"]-CAB_ORIGIN:
        x["offset"]-CAB_ORIGIN+x["compressed_bytes"]]) for x in rows}


def get_key(raw, native):
    assert sha(raw)==PREFIX_SHA
    assert raw[:4]==b"PK\x03\x04"
    n,x=struct.unpack_from("<HH",raw,26)
    assert raw[30:30+n]==b"data2.cab"
    assert PREFIX_START+30+n+x==937286
    rows=native["archive_recovery"]["executable_descriptors"]
    matches=[v for v in rows if v["name"]=="sa_85_free.exe" and v["link_flags"]==2]
    assert len(matches)==1
    row=matches[0]
    needed=row["offset"]+row["compressed_bytes"]
    cab=zlib.decompressobj(-15).decompress(raw[30+n+x:],needed)
    assert len(cab)==needed
    exe=extract(row,cab[row["offset"]:needed])
    assert sha(exe)=="88b7b453b63c310b41f6373a9adacdd2f39fb2125283a203e126e4d79dee539c"
    return key_from_exe(exe)


def key_from_exe(exe):
    pe=struct.unpack_from("<I",exe,0x3c)[0]
    assert exe[pe:pe+4]==b"PE\0\0"
    count=struct.unpack_from("<H",exe,pe+6)[0]
    optional=struct.unpack_from("<H",exe,pe+20)[0]
    base=struct.unpack_from("<I",exe,pe+24+28)[0]
    addr=0x4BF3DC
    for i in range(count):
        _,rva,size,off=struct.unpack_from("<4I",exe,pe+24+optional+40*i+8)
        if base+rva<=addr and addr+21<=base+rva+size:
            k=exe[off+addr-base-rva:off+addr-base-rva+21]
            assert sha(k)=="3aa7ffe4612e81d8867164e9cdf62d1431745c31a79921a7cbaff5af83ab469b"
            return k
    raise ValueError("key range absent")


def decode(raw,key):
    masks=key+b"\0"
    out=bytearray()
    i=0
    for v in raw:
        assert v!=0
        m=masks[i]
        out.append(v if v in (10,m,10^m) else v^m)
        i=0 if v==10 else (i+1)%len(masks)
    return bytes(out)


def album_index(album):
    entries=album["analysis"]["programs"]
    byname={}
    unknown=[]
    for program in entries:
        for row in program["entries"]:
            label=row.get("compiled_label")
            if not label:
                unknown.append({"program":program["program"],"ordinal":row["ordinal"],"slot":row["slot"],"face":row["face"],"classification":row["classification"]})
                continue
            byname.setdefault(label,[]).append({
                "program":program["program"],"ordinal":row["ordinal"],
                "slot":row["slot"],"face":row["face"],
                "source_record_sha256":row["source_record_sha256"]})
    return byname,unknown


def analyze(members,key,album):
    byname,unknown=album_index(album)
    result={"tables":{},"exact_title_matches":[],"official_grants":0,
            "album_named_positions":sum(map(len,byname.values())),
            "album_unresolved_positions":len(unknown),"unresolved_album_records":unknown}
    for name,raw in members.items():
        plain=decode(raw,key)
        assert sha(plain)==PLAIN_HASHES[name] and decode(plain,key)==raw
        rows=[(i,line.rstrip(b"\r")) for i,line in enumerate(plain.split(b"\n"),1)
              if line.strip() and not line.startswith(b"#")]
        result["tables"][name]={"plaintext_sha256":sha(plain),"records":len(rows)}
        if name!="shopsellitems.bin":
            continue
        assert len(rows)==551
        for number,line in rows:
            cells=line.split(b",")
            assert len(cells)==9
            title=cells[2].decode("gb18030").strip()
            if title in byname:
                assert re.fullmatch(rb"[+-]?[0-9]+",cells[0].strip())
                result["exact_title_matches"].append({
                    "line":number,"shop_index_key":int(cells[0]),"name":title,
                    "line_sha256":sha(line),"album_positions":byname[title],
                    "qualification":"EXACT_CLIENT_LABEL_ONLY_NOT_GRANT_OR_PRODUCT_ID"})
    return result


def run():
    receipt=load(RECEIPT)
    native=load(NATIVE)
    album=load(ALBUM,GOV)
    report={"strategy":"LATER_PINNED_RESTART_TAIL_FIRST","requests":[],
            "prior_member_pins":PIN,"original_assets_published":False}
    members=None
    for url in CAPTURES:
        info,raw=read_range(url,TAIL_START,TAIL_END)
        report["requests"].append(info)
        if raw is not None:
            try:
                members=tail_decode(raw,receipt["members"])
                break
            except (AssertionError,ValueError,zlib.error,struct.error) as exc:
                info["member_validation"]="FAIL:"+type(exc).__name__
    if members is None:
        report["result"]="NARROW_TAIL_UNAVAILABLE_OR_UNVERIFIED"
        return report
    report["verified_members"]={k:{"bytes":len(v),"sha256":sha(v)} for k,v in members.items()}
    print("CN85_VERIFIED_MEMBER_STAGE="+json.dumps(report,ensure_ascii=True,separators=(",",":")),flush=True)
    # No prefix request at all unless the actual table members are authenticated.
    info,raw=read_range(CAPTURES[1],PREFIX_START,PREFIX_END)
    report["requests"].append(info)
    if raw is None or sha(raw)!=PREFIX_SHA:
        report["result"]="TABLES_VERIFIED_PREFIX_UNAVAILABLE"
        return report
    key=get_key(raw,native)
    print("CN85_VERIFIED_PREFIX_STAGE="+json.dumps({"prefix_sha256":sha(raw),"key_sha256":sha(key),"original_assets_published":False},separators=(",",":")),flush=True)
    report["analysis"]=analyze(members,key,album)
    report["result"]="ORIGINAL_TABLES_AND_EXACT_LABEL_COMPARISON_VERIFIED"
    return report


def local_members(directory):
    """Use only authorized, already extracted original members; no network or publication."""
    receipt=load(RECEIPT)
    native=load(NATIVE)
    album=load(ALBUM,GOV)
    directory=Path(directory)
    members={}
    for row in receipt["members"]:
        name=row["name"]
        path=directory/name
        assert path.is_file() and path.stat().st_size==row["bytes"], f"{name}: size mismatch"
        raw=path.read_bytes()
        assert sha(raw)==row["decoded_sha256"], f"{name}: SHA-256 mismatch"
        assert hashlib.md5(raw).hexdigest()==row["member_md5"], f"{name}: MD5 mismatch"
        members[name]=raw
    exe_name="sa_85_free.exe"
    exe_row=next(x for x in native["archive_recovery"]["executable_descriptors"]
                 if x["name"]==exe_name and x["link_flags"]==2)
    path=directory/exe_name
    assert path.is_file() and path.stat().st_size==exe_row["bytes"], "executable size mismatch"
    exe=path.read_bytes()
    assert sha(exe)=="88b7b453b63c310b41f6373a9adacdd2f39fb2125283a203e126e4d79dee539c"
    assert hashlib.md5(exe).hexdigest()==exe_row["member_md5"]
    key=key_from_exe(exe)
    return {"strategy":"AUTHORIZED_LOCAL_MEMBERS","result":"ORIGINAL_TABLES_AND_EXACT_LABEL_COMPARISON_VERIFIED",
            "verified_members":{k:{"bytes":len(v),"sha256":sha(v)} for k,v in members.items()},
            "verified_executable_sha256":sha(exe),"analysis":analyze(members,key,album),
            "original_assets_published":False}


def verify_album():
    album=load(ALBUM,GOV)
    named,unknown=album_index(album)
    assert sum(map(len,named.values()))==1210
    assert len(unknown)==44
    assert all(x["classification"]=="UNRESOLVED_RECORD_SHAPE" for x in unknown)
    assert {x["program"] for x in unknown}=={"sa_85_free.exe","sa_25_payment.exe"}
    print("CN85_ALBUM_INDEX_PASS 1210 named positions; 44 unresolved positions",flush=True)


if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--verify-album",action="store_true")
    mode.add_argument("--local-members",type=Path)
    mode.add_argument("--network",action="store_true")
    args=parser.parse_args()
    verify_album()
    if args.local_members is not None or args.network:
        report=local_members(args.local_members) if args.local_members is not None else run()
        print("CN85_NARROW_RESTART="+json.dumps(report,ensure_ascii=True,separators=(",",":")),flush=True)
