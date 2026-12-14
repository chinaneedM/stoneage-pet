"""Controlled structural boundary tests; not historical source evidence."""
import struct
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.pet_same_bundle_sprites import SameBundleSprites, bounded_terminal_zero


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

    def test_coverage_routes_and_partial_decode(self):
        with TemporaryDirectory() as root:
            obj=self.make(root)
            cases={(1,2,100001),(2,3,100002)}
            refs={100001:[("tw10","test-a","fixture-hash",0)],
                  100002:[("hf74","test-b","fixture-hash",1)]}
            rows=obj.coverage_routes((cases,refs))
            self.assertEqual(rows[100001]["coverage"],"all_referenced_bitmaps_decoded")
            self.assertEqual(rows[100002]["coverage"],"absent")
            self.assertIsNone(rows[100002]["selected_resource"])
            self.assertEqual(rows[100002]["compatible_options"],tuple(refs[100002]))
            obj.spr=struct.pack("<HHII",0,0,8,2)+struct.pack("<IhhH",7,0,0,0)+struct.pack("<IhhH",8,0,0,0)
            obj.groups[100001][0]=({"offset":0,"anim_size":1},len(obj.spr))
            self.assertEqual(obj.coverage_class(obj.inspect(100001)),"some_referenced_bitmaps_decoded")

    def test_duplicate_physical_occurrences_keep_distinct_candidates(self):
        with TemporaryDirectory() as root:
            obj=self.make(root)
            import hashlib
            a=obj.spr
            b=struct.pack("<HHII",1,2,8,1)+struct.pack("<IhhH",7,0,0,0)
            obj.spr=a+b
            obj.groups[100001]=[
                ({"index":1,"offset":0,"anim_size":1},len(a)),
                ({"index":2,"offset":len(a),"anim_size":1},len(a+b))]
            options=[("tw10","fixture",hashlib.sha256(b).hexdigest(),0)]
            r=obj.coverage_routes(({(1,2,100001)},{100001:options}))[100001]
            self.assertEqual(r["coverage"],"ambiguous_group")
            self.assertIsNone(r["selected_resource"])
            self.assertEqual([o["exact_physical_segment_candidate_match"] for o in r["occurrences"]],[False,True])
            self.assertTrue(all(o["coverage"]=="all_referenced_bitmaps_decoded" for o in r["occurrences"]))

    def test_narrow_terminal_zero_is_not_strict_or_general_truncation(self):
        with TemporaryDirectory() as root:
            obj=self.make(root)
            def block(payload):
                return b"RD"+bytes([1,0])+struct.pack("<III",2,2,16+len(payload))+payload
            good=block(bytes([3,1,2,3,0xc2]))
            meta={"width":2,"height":2}
            self.assertEqual(bounded_terminal_zero(good,meta),bytes([1,2,3,0]))
            for bad in (block(bytes([3,1,2,3,0xc3])),
                        block(bytes([2,1,2,0xc2])),
                        block(bytes([4,1,2,3,4,0xc2])),
                        block(bytes([3,1,2,3,0xc2,0])),
                        block(bytes([3,1,2,3,0x82,0]))):
                self.assertIsNone(bounded_terminal_zero(bad,meta))
            self.assertIsNone(bounded_terminal_zero(good,{"width":1,"height":4}))
            obj.real.write_bytes(good)
            obj.real_size=len(good)
            obj.bitmaps[7][0]["size"]=len(good)
            row=obj.inspect(100001)
            self.assertEqual(row["counts"]["decode_rejected"],1)
            self.assertEqual(row["counts"]["bounded_terminal_zero_candidate"],1)
            self.assertEqual(row["decode_rejection_classes"],{"output_overflow":1})
            self.assertEqual(obj.coverage_class(row),"no_referenced_bitmaps_decoded")

    def test_explicit_local_preview_revision_and_frames(self):
        from tools.pet_same_bundle_roster_preview import SameBundleRosterPreview
        with TemporaryDirectory() as root:
            obj=self.make(root)
            obj.groups[100001][0][0]["index"]=4
            preview=SameBundleRosterPreview.__new__(SameBundleRosterPreview)
            preview.sprites=obj
            preview.revision=1
            preview.rows={0:{"graphic_id":100001,"template_id":10,"variant_id":20}}
            option,=preview.sequence_options(0)
            choice={k:option[k] for k in ("record_index","segment_sha256","sequence_index")}
            plan=preview.sequence_for_slot(slot=0,**choice)
            frame=preview.read_frame(plan,0)
            self.assertEqual(frame["pixel_indices"],bytes([1,2,3,4]))
            self.assertEqual(frame["grade"],"strict_indexed")
            for bad in (dict(choice,record_index=5),dict(choice,sequence_index=-1),
                        dict(choice,segment_sha256="wrong")):
                with self.assertRaises(ValueError):
                    preview.sequence_for_slot(slot=0,**bad)
            with self.assertRaises(ValueError):
                preview.read_frame(plan,1)
            preview.revision+=1
            with self.assertRaisesRegex(ValueError,"stale"):
                preview.read_frame(plan,0)

    def test_sentinel_is_not_an_image(self):
        with TemporaryDirectory() as root:
            obj=self.make(root,bitmap=0xffffffff)
            c=obj.inspect(100001)["counts"]
            self.assertEqual(c["sentinels"],1)
            self.assertNotIn("rd_joined",c)
            self.assertNotIn("strict_indexed_decoded",c)


if __name__=="__main__":
    unittest.main()
