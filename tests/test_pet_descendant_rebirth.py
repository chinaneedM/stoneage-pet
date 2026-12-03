"""Bounded static replay of the pinned descendant NPC rebirth path, not retail rules."""
import struct
from pathlib import Path
import json
import unittest

ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / "evidence/source-screen/descendant-rebirth-static-core.json"

def f32(x):
    return struct.unpack("<f", struct.pack("<f", x))[0]

def trunc_div(a,b):
    if b <= 0:
        raise ValueError("nonpositive denominator outside portable replay")
    return (abs(a)//b) * (-1 if a < 0 else 1)

def answer(m,p,lv,rank,prior,second_enabled=True):
    if not (0 <= m <= 150 and p >= 0 and lv >= 80 and 0 <= rank <= 5 and prior in (0,1)):
        raise ValueError("outside bounded NPC input")
    if prior and not second_enabled:
        raise ValueError("second rebirth disabled")
    t=f32(m/100)
    x=t
    for _ in range(4):
        x=f32(x*t)
    bonus=0 if x < 1 else int(f32(x*1.3))
    factor=int((5-rank)*1.2)+5
    raw=bonus+p+trunc_div(min(lv,130)-100,factor)
    return bonus,raw,min(raw,200 if prior and second_enabled else 150)

def replay(helper,target,lv,rank,prior,offsets,allocation,initnum,second_enabled=True):
    if len(helper)!=4 or len(target)!=4 or any(type(x) is not int or not 0<=x<=255 for x in (*helper,*target)):
        raise ValueError("four packed bytes required")
    if len(offsets)!=4 or any(type(x) is not int or not -2<=x<=2 for x in offsets):
        raise ValueError("invalid offset")
    if len(allocation)!=4 or any(type(x) is not int or x<0 for x in allocation) or sum(allocation)!=10:
        raise ValueError("ten allocations required")
    if type(initnum) is not int or initnum<=0:
        raise ValueError("positive INITNUM required")
    m,p=min(sum(helper),150),sum(target)
    bonus,raw,ans=answer(m,p,lv,rank,prior,second_enabled)
    weighted=[trunc_div(ans*(a+4*b),m+4*p) for a,b in zip(helper,target)]
    packed=[a+b for a,b in zip(weighted,offsets)]
    # Negative shifted C values and non-byte components are not portable.
    # Limit top byte to 127 to avoid signed left-shift overflow.
    if any(not 0<=x<=255 for x in packed) or packed[0]>127:
        raise ValueError("nonportable C packed value")
    new_rank=next(i for i,v in enumerate((130,100,95,85,80,0)) if sum(packed)>=v)
    return {"bonus":bonus,"raw":raw,"answer":ans,"weighted":weighted,"packed":packed,
            "allocpoint":sum(x<<s for x,s in zip(packed,(24,16,8,0))),"rank":new_rank,
            "internal":[(a+b)*initnum for a,b in zip(packed,allocation)],"level":1,
            "slots":7,"rebirth":prior+1 if second_enabled else 1}

class TestDescendantRebirth(unittest.TestCase):
    def test_c_witness(self):
        receipt=json.loads(RECEIPT.read_text())
        self.assertFalse(receipt["same_deployment_verified"])
        for m,p,l,r,bonus,raw in receipt["local_c_arithmetic_witness"]["rows"]:
            self.assertEqual(answer(m,p,l,r,0),(bonus,raw,min(raw,150)))
        self.assertEqual(answer(150,190,140,5,1),(9,205,200))
    def test_exact_transition(self):
        x=replay([25]*4,[25]*4,130,0,0,[0]*4,[10,0,0,0],20)
        self.assertEqual(x["answer"],103)
        self.assertEqual(x["weighted"],[25]*4)
        self.assertEqual(x["packed"],[25]*4)
        self.assertEqual(x["allocpoint"],0x19191919)
        self.assertEqual(x["rank"],1)
        self.assertEqual(x["internal"],[700,500,500,500])
        self.assertEqual((x["level"],x["slots"],x["rebirth"]),(1,7,1))
    def test_clamped_sum_not_components(self):
        x=replay([50]*4,[25]*4,130,0,0,[0]*4,[0,0,0,10],20)
        self.assertEqual(x["answer"],111)
        self.assertEqual(x["weighted"],[30]*4)
        self.assertGreater(sum(x["weighted"]),x["answer"])
    def test_offsets_precede_rank_and_allocation(self):
        x=replay([25]*4,[25]*4,130,0,0,[-2]*4,[0,0,0,10],20)
        self.assertEqual(x["rank"],3)
        self.assertEqual(x["packed"],[23]*4)
        self.assertEqual(x["internal"],[460,460,460,660])
    def test_invalid_domain(self):
        with self.assertRaises(ValueError):
            replay([0]*4,[0]*4,80,0,0,[0]*4,[10,0,0,0],20)
        with self.assertRaises(ValueError):
            answer(150,100,100,0,1,False)
        with self.assertRaises(ValueError):
            replay([25]*4,[25]*4,130,0,0,[0]*4,[9,0,0,0],20)

if __name__=="__main__":
    unittest.main()
