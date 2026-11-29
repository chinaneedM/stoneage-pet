"""Bounded alternate official distribution metadata, not executable acquisition."""
import base64
import concurrent.futures
import hashlib
import json
import urllib.parse
from pet_taozhu_archive_probe import ARCHIVE,FIELDS,Links,request
from pet_taozhu_distinct_pages import key
TARGETS=(
 ("alternate-download-main","http://www.stoneage2.com.tw/download.php?c=2","exact"),
 ("alternate-download-patch","http://www.stoneage2.com.tw/download.php?c=1","exact"),
 ("alternate-file-directory","http://www.stoneage2.com.tw/data/files/","prefix"),
 ("original-file-directory","http://www.stoneage.tw/data/files/","prefix"),
 ("operator-mirror-directory","http://118.163.219.95/","prefix"),
 ("operator-update-directory","http://122.147.86.8/","prefix"),
)
def probe(item):
    label,target,match=item
    params=[("url",target),("matchType",match),("from","2011"),("to","2016"),("output","json"),("fl",",".join(FIELDS)),("limit","200")]
    if match=="prefix":
        params.append(("filter","original:.*(?i:[.](exe|zip|rar|7z|msi|dat|txt|ini|lst|xml|bin))(?:[?].*)?$"))
    url=ARCHIVE+"/cdx/search/cdx?"+urllib.parse.urlencode(params)
    m,b=request(url)
    result={"id":label,"target":target,"match_type":match,"query":url,"response":m,"rows":[],"page_replays":[]}
    if m.get("http")!=200 or m.get("truncated"):
        result["status"]="UNAVAILABLE_OR_BOUNDED"
        return result
    try:
        data=json.loads(b) if b.strip() else []
        assert not data or (data[0]==FIELDS and all(len(x)==len(FIELDS) for x in data[1:]))
        result["rows"]=[dict(zip(FIELDS,x)) for x in data[1:]]
        result["status"]="PARSED"
    except (AssertionError,ValueError,TypeError):
        result["status"]="NON_CDX"
        return result
    if match=="exact":
        seen=set()
        for x in result["rows"]:
            if x["statuscode"]!="200" or x["mimetype"]!="text/html" or x["digest"] in seen:continue
            seen.add(x["digest"])
            if len(result["page_replays"])>=4:break
            u=ARCHIVE+"/web/"+x["timestamp"]+"id_/"+x["original"]
            meta,raw=request(u)
            rr={"cdx":x,"url":u,"response":meta,"digest_matches":None,"links":[]}
            if meta.get("http")==200 and not meta.get("truncated") and "html" in meta.get("content_type","").lower():
                d=base64.b32encode(hashlib.sha1(raw).digest()).decode()
                rr["recomputed_digest"]=d
                rr["digest_matches"]=d==x["digest"]
                p=Links();p.feed(raw.decode("utf-8","replace"))
                rr["links"]=sorted(set(urllib.parse.urljoin(x["original"],v) for v in p.links))[:40]
            result["page_replays"].append(rr)
    return result
if __name__=="__main__":
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as e:
        rows=list(e.map(probe,TARGETS))
    for row in rows:print("ALT_ROUTE="+json.dumps(row,ensure_ascii=False,separators=(",",":")),flush=True)
    print("ALT_SUMMARY="+json.dumps({"queries":len(rows),"parsed":sum(x["status"]=="PARSED" for x in rows),"metadata_rows":sum(len(x["rows"]) for x in rows),"replays":sum(len(x["page_replays"]) for x in rows),"digest_matches":sum(y["digest_matches"] is True for x in rows for y in x["page_replays"]),"original_binary_bytes":0,"official_closures":0}),flush=True)
