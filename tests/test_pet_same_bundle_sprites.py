"""Controlled structural boundary tests; not historical source evidence."""
import struct
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.pet_same_bundle_sprites import SameBundleSprites


class SpriteJoinTests(unittest.TestCase):
    def make(self,root,*,flag=0,dimensions=(2,2),bitmap=7):
        obj=SameBundleSprites.__new__(SameBundleSprites)
        obj.payload_status="present"
        obj.payload_matches=1
        obj.spr=struct.pack("<HHII",0,0,8,1)+struct.pack("<IhhH",bitmap,0,0,0)
        obj.groups={100001:[({"offset":0,"anim_size":1},len(obj.spr))]}
        rd=b"RD"+bytes([flag,0])+struct.pack("<III",*dimensions,20)+bytes([1,2,3,4])
        obj.real=Path(root)/"fixture.real"
        obj.real.write_bytes(rd)
        obj.real_size=len(rd)
        obj.bitmaps={7:[{"adder":0,"size":len(rd),"width":2,"height":2}]}
        return obj

    def test_strict_decode_and_census(self):
        with TemporaryDirectory() as root:
            obj=self.make(root)
            result=obj.inspect(100001)
            self.assertEqual(result["status"],"parsed")
            self.assertEqual(result["counts"]["strict_indexed_decoded"],1)
            c=obj.census({(1,2,100001),(1,3,100001),(2,4,100002)})
            self.assertEqual((c["index_present"],c["index_absent"],c["strict_indexed_decoded_graphics"]),(1,1,1))

    def test_missing_payload_and_duplicate_index_are_not_rendered(self):
        with TemporaryDirectory() as root:
            obj=self.make(root)
            obj.spr=None
            obj.payload_matches=0
            obj.payload_status="missing"
            self.assertEqual(obj.inspect(100001),{"status":"sprite_payload_missing"})
            self.assertEqual(obj.inspect(100002),{"status":"absent"})
            c=obj.census({(1,2,100001),(2,3,100002)})
            self.assertEqual(c["strict_indexed_decoded_graphics"],0)
            obj.groups[100001]*=2
            self.assertEqual(obj.inspect(100001),{"status":"ambiguous_group"})

    def test_unsupported_and_geometry_mismatch_are_not_decoded(self):
        with TemporaryDirectory() as root:
            obj=self.make(root,flag=3)
            self.assertEqual(obj.inspect(100001)["counts"]["unsupported_flag"],1)
            obj=self.make(root,dimensions=(1,4))
            self.assertEqual(obj.inspect(100001)["counts"]["decode_geometry_mismatch"],1)
            obj.spr=obj.spr[:-1]
            self.assertEqual(obj.inspect(100001)["status"],"bad_span")

    def test_sentinel_is_not_an_image(self):
        with TemporaryDirectory() as root:
            obj=self.make(root,bitmap=0xffffffff)
            c=obj.inspect(100001)["counts"]
            self.assertEqual(c["sentinels"],1)
            self.assertNotIn("rd_joined",c)
            self.assertNotIn("strict_indexed_decoded",c)


if __name__=="__main__":
    unittest.main()
