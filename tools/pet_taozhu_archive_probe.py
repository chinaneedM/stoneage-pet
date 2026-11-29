"""Bounded archive metadata screen for historical Taozhu PC distribution.
No live historical host, binaries, installers, private servers or credentials.
"""
import argparse
import concurrent.futures
import hashlib
import json
import re
import urllib.request
import urllib.parse
import urllib.error
from html.parser import HTMLParser

ARCHIVE = "https://web.archive.org"
TARGETS = (
    ("2012-installer", "http://61.66.116.158/Sa_Free_installation.exe", "BINARY_METADATA"),
    ("2012-manual-patch", "http://61.66.116.158/sa.rar", "BINARY_METADATA"),
    ("official-installer-page", "http://www.stoneage.tw/download.php?c=2", "HTML_INDEX"),
    ("official-patch-page", "http://www.stoneage.tw/download.php?c=1", "HTML_INDEX"),
    ("2014-player-backup", "https://www.dropbox.com/s/lpjk9r658h6kxac/Sa_Free_installation.exe?dl=0", "BACKUP_METADATA"),
    ("2012-announcement", "http://www.stoneage.tw/news.php?id=1071", "HTML_INDEX"),
)
DISCOVERED = (
    ("2014-site-installer", "http://www.stoneage.tw/data/files/Sa_Free_installation.exe", "BINARY_METADATA"),
    ("2014-mirror-installer", "http://118.163.219.95/Sa_Free_installation.exe", "BINARY_METADATA"),
    ("2013-patch-183", "http://122.147.86.8/updates_183.zip", "BINARY_METADATA"),
    ("2013-patch-184", "http://122.147.86.8/updates_184.zip", "BINARY_METADATA"),
)
FIELDS = ["timestamp","original","statuscode","mimetype","digest","length"]
class ArchiveOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).netloc != "web.archive.org":
            raise ValueError("external redirect refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def request(url, cap=262144):
    assert urllib.parse.urlsplit(url).netloc == "web.archive.org"
    opener = urllib.request.build_opener(ArchiveOnly())
    req = urllib.request.Request(url, headers={"User-Agent":"StoneAge-Historical-Research/1.0 (bounded archive metadata)"})
    try:
        with opener.open(req, timeout=18) as res:
            raw = res.read(cap+1)
            meta = {"http":res.status,"bytes_read":len(raw),"truncated":len(raw)>cap,
                    "content_type":res.headers.get("Content-Type",""),"sha256":hashlib.sha256(raw).hexdigest()}
            return meta,raw[:cap]
    except urllib.error.HTTPError as exc:
        return {"http":exc.code,"error":"HTTP_ERROR"},b""
    except Exception as exc:
        return {"http":None,"error":type(exc).__name__,"detail":str(exc)[:180]},b""

class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links=[]
    def handle_starttag(self,tag,attrs):
        for key,val in attrs:
            if key in ("href","src") and val and re.search(r"(?i)\.(?:exe|rar|zip|msi|7z)(?:[?#]|$)",val):
                self.links.append(val)

def run(target):
    key, original, kind = target
    query=ARCHIVE+"/cdx/search/cdx?"+urllib.parse.urlencode({"url":original,"matchType":"exact","from":"2011","to":"2016","output":"json","fl":",".join(FIELDS),"limit":"100"})
    meta,raw=request(query)
    out={"id":key,"historical_url":original,"kind":kind,"query":query,"response":meta,"rows":[],"replay":None}
    if meta.get("http")!=200 or meta.get("truncated"):
        out["result"]="INDEX_UNAVAILABLE_OR_BOUNDED"
        return out
    try:
        data=json.loads(raw) if raw.strip() else []
        if data:
            assert data[0]==FIELDS and all(len(row)==len(FIELDS) for row in data[1:])
            out["rows"]=[dict(zip(FIELDS,row)) for row in data[1:]]
        out["result"]="METADATA_PARSED"
    except (ValueError,AssertionError,TypeError):
        out["result"]="NON_CDX_RESPONSE"
        return out
    if kind=="HTML_INDEX":
        hits=[x for x in out["rows"] if x["statuscode"]=="200" and x["mimetype"]=="text/html" and re.fullmatch(r"\d{14}",x["timestamp"])]
        if hits:
            # One bounded HTML replay per page, with exact archived URL.
            h=min(hits,key=lambda x:abs(int(x["timestamp"][:8])-20140909))
            replay=ARCHIVE+"/web/"+h["timestamp"]+"id_/"+h["original"]
            m,b=request(replay)
            rr={"url":replay,"response":m,"download_link_candidates":[]}
            if m.get("http")==200 and "html" in m.get("content_type","").lower() and not m.get("truncated"):
                parser=Links()
                parser.feed(b.decode("utf-8","replace"))
                rr["download_link_candidates"]=sorted(set(parser.links))[:40]
            out["replay"]=rr
    return out

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--phase", choices=("initial","discovered"), required=True)
    args=p.parse_args()
    targets=TARGETS if args.phase=="initial" else DISCOVERED
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        rows=list(pool.map(run,targets))
    for row in rows:
        print("TAOZHU_ROUTE="+json.dumps(row,ensure_ascii=False,separators=(",",":")),flush=True)
    print("TAOZHU_SUMMARY="+json.dumps({"routes":len(rows),"parsed":sum(x["result"]=="METADATA_PARSED" for x in rows),"cdx_rows":sum(len(x["rows"]) for x in rows),"original_binary_bytes":0,"official_closures":0}),flush=True)
