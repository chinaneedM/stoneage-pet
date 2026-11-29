"""Replay remaining distinct archived official download pages; query only new file routes."""
import base64
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urljoin, urlsplit
from pet_taozhu_archive_probe import ARCHIVE, Links, request, run
from pet_native_evidence import git_blob

ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/"evidence/source-screen"
PINS={
    "TW-taozhu-archive-route-screen.json":"7a8c3a24136fd602ab9bbdb593ba482baa03419b",
    "TW-taozhu-discovered-binary-route-screen.json":"281fc5c355e6dcb2fc0eb9280497da36ac6c83d4",
}
def load(name):
    raw=(BASE/name).read_bytes()
    assert git_blob(raw)==PINS[name]
    return json.loads(raw)

def key(url):
    p=urlsplit(url)
    host=(p.hostname or "").lower()
    if host.startswith("www."):
        host=host[4:]
    port=p.port
    if port not in (None,80,443):
        host+=":"+str(port)
    return (host,p.path,p.query)

def jobs():
    a,b=[load(n) for n in PINS]
    done={x["replay"]["url"] for x in a["rows"] if x["replay"]}
    seen=set()
    out=[]
    for x in a["rows"]:
        for row in x["rows"]:
            if row["statuscode"]!="200" or row["mimetype"]!="text/html":
                continue
            url=ARCHIVE+"/web/"+row["timestamp"]+"id_/"+row["original"]
            if url in done:
                seen.add(row["digest"])
    for x in a["rows"]:
        for row in x["rows"]:
            if row["statuscode"]!="200" or row["mimetype"]!="text/html" or row["digest"] in seen:
                continue
            seen.add(row["digest"])
            out.append(row)
    known={key(x["historical_url"]) for x in a["rows"]+b["rows"]}
    assert len(out)==12
    return out,known

def replay(row):
    url=ARCHIVE+"/web/"+row["timestamp"]+"id_/"+row["original"]
    m,b=request(url)
    result={"cdx":row,"url":url,"response":m,"digest_matches":None,"links":[]}
    if m.get("http")!=200 or m.get("truncated") or "html" not in m.get("content_type","").lower():
        return result
    digest=base64.b32encode(hashlib.sha1(b).digest()).decode()
    result["recomputed_payload_digest"]=digest
    result["digest_matches"]=digest==row["digest"]
    parser=Links()
    parser.feed(b.decode("utf-8","replace"))
    for v in sorted(set(parser.links))[:40]:
        absolute=urljoin(row["original"],v)
        p=urlsplit(absolute)
        if p.scheme in ("http","https") and p.hostname and not p.username and not p.password and p.hostname!="web.archive.org":
            result["links"].append({"literal":v,"resolved":absolute})
    return result

def main():
    pages,known=jobs()
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        results=list(ex.map(replay,pages))
    new={}
    for page in results:
        print("TAOZHU_PAGE="+json.dumps(page,ensure_ascii=False,separators=(",",":")),flush=True)
        for link in page["links"]:
            k=key(link["resolved"])
            if k not in known:
                entry=new.setdefault(k,{"url":link["resolved"],"pages":[]})
                entry["pages"].append({"timestamp":page["cdx"]["timestamp"],"digest_matches":page["digest_matches"],"literal":link["literal"]})
    assert len(new)<=40, "scope exceeds bounded query count"
    routes=list(new.values())
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        queries=list(ex.map(run,[(f"new-{i+1}",x["url"],"BINARY_METADATA") for i,x in enumerate(routes)]))
    for route,q in zip(routes,queries):
        print("TAOZHU_NEW="+json.dumps({"origin":route,"probe":q},ensure_ascii=False,separators=(",",":")),flush=True)
    print("TAOZHU_DISTINCT_SUMMARY="+json.dumps({"pages":len(results),"readable":sum(p["response"].get("http")==200 and p["digest_matches"] is not None for p in results),"digest_matches":sum(p["digest_matches"] is True for p in results),"new_paths":len(routes),"parsed":sum(q["result"]=="METADATA_PARSED" for q in queries),"file_index_rows":sum(len(q["rows"]) for q in queries),"original_binary_bytes":0,"official_closures":0}),flush=True)

if __name__=="__main__":
    main()
