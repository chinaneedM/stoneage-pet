"""Fetch only the exact public pinned script, verify raw Git blob, print derived numeric fields.
No original bytes are stored in the repository or uploaded as artifacts.
"""
import hashlib
import re
import urllib.request
from collections import Counter

URL="https://raw.githubusercontent.com/gavinlinasd/StoneAge/1f90cb6cb57c1df70f39cde77a5a8ccd98b66c56/gmsv/data/npc/king/event69_7"
EXPECTED="d1df08da8256cb4de3274e323583504c43a9f13a"
with urllib.request.urlopen(URL,timeout=20) as r:
    data=r.read(100000)
actual=hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest()
print("SCRIPT_BYTES",len(data),"GIT_SHA1",actual)
if len(data)!=5739 or actual!=EXPECTED:
    raise SystemExit("SCRIPT_RAW_FINGERPRINT_MISMATCH")
for i,line in enumerate(data.splitlines(),1):
    m=re.fullmatch(rb"\s*(GetRandItem|DelItem|GetPet|EndSetFlg):([0-9,*]+)\s*",line)
    if m:
        print("SCRIPT_NUMERIC",i,m[1].decode("ascii"),m[2].decode("ascii"))
print("SCRIPT_RAW_FINGERPRINT_PASS")
