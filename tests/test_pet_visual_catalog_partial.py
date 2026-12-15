"""Synthetic partial-source rows and actual Tk manual inspection boundaries."""
import json
import os
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock
from PIL import Image

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from pet_partial_frame_audit import partial_plan, read_position, VALID, MISSING, GEOMETRY
from pet_visual_catalog_partial import PartialWindow, targets


def fixture(gid='1536'):
    c=Mock();h='a'*64;graphic=101852
    valid=dict(bitmap=10,width=2,height=2,path='motion-10.png',grade='STRICT_PIXEL_RECEIPT',
               indexed_pixel_sha256='b'*64,png_sha256='c'*64)
    if gid=='1536':
        lane=9;key='mixed_sequences';f=[None,1,2,3];geo=[];missing=1
        meta={'10':valid}
    else:
        lane=10;key='unresolved_sequences';f=[11,1,2,3];geo=[123];missing=0
        meta={'10':valid,'11':dict(bitmap=11,grade='SOURCE_READ_UNRESOLVED',geometry='NONPOSITIVE_GEOMETRY',
              width=4,height=-307,size=16,path=None,indexed_pixel_sha256=None,png_sha256=None,
              runtime_verified=False,rd_sha256='d'*64)}
    g=dict(graphic=graphic,spr_sha256=h,all_source_sequences=1)
    g[key]=[dict(index=0,action=4,direction=7,duration=100,count=2,frames=[[10,0,0,1],f])]
    doc=dict(motion_groups={gid:g},motion_bitmaps=meta)
    ref=dict(graphic=graphic,spr_sha256=h,animation_headers=1,frame_occurrences=2,
             sentinel_frames=missing,geometry_indices=geo)
    idx=Mock();idx._read.return_value=json.dumps(doc).encode()
    first=Mock();first._members={f'tw85-r{lane}/motion-10.png'}
    other=Mock();other._members=set()
    c.residual_archive.side_effect=lambda name:idx if 'Index' in name else first if 'Assets-1' in name else other
    c.decode_residual.return_value=Image.new('RGBA',(2,2),(10,10,10,255))
    return c,ref,graphic,idx,doc


class PartialTests(unittest.TestCase):
    def test_missing_position_does_not_decode_or_play(self):
        c,ref,g,_,_=fixture()
        plan=partial_plan(c,'1536',ref,[g])
        self.assertEqual([f['status'] for f in plan[0]['frames']],[VALID,MISSING])
        self.assertFalse(plan[0]['playable'])
        c.decode_residual.assert_not_called()
        self.assertIsNone(read_position(c,plan,1))
        c.decode_residual.assert_not_called()
        self.assertEqual(read_position(c,plan,0).size,(2,2))
        c.decode_residual.assert_called_once()
        with self.assertRaisesRegex(ValueError,'position'):
            read_position(c,plan,True)

    def test_nonpositive_geometry_is_not_a_frame(self):
        c,ref,g,_,_=fixture('1541')
        plan=partial_plan(c,'1541',ref,[g])
        self.assertEqual(plan[0]['frames'][1]['status'],GEOMETRY)
        self.assertEqual(plan[0]['frames'][1]['geometry'],[4,-307])
        self.assertIsNone(read_position(c,plan,1))
        c.decode_residual.assert_not_called()

    def test_metadata_and_binding_failure(self):
        c,ref,g,idx,doc=fixture()
        with self.assertRaisesRegex(ValueError,'catalog identity'):
            partial_plan(c,'1536',ref,[g+1])
        with self.assertRaisesRegex(ValueError,'missing/geometry inventory'):
            partial_plan(c,'1536',dict(ref,sentinel_frames=0),[g])
        plan=partial_plan(c,'1536',ref,[g])
        plan[0]['frames'][0]['png_sha256']='wrong'
        with self.assertRaisesRegex(ValueError,'fingerprint binding'):
            read_position(c,plan,0)
        c.decode_residual.assert_not_called()
        doc['motion_groups']['1536']['mixed_sequences'][0]['frames'][0][0]=True
        idx._read.return_value=json.dumps(doc).encode()
        with self.assertRaisesRegex(ValueError,'bitmap number'):
            partial_plan(c,'1536',ref,[g])

    def test_target_isolation(self):
        from pet_partial_frame_audit import TARGETS
        c=Mock()
        c.hf74={gid:dict(spr_sha256=gid,graphic=int(gid)) for gid in TARGETS}
        c.records={gid:dict(graphics=(int(gid),),options=[]) for gid in TARGETS}
        self.assertEqual(targets(c),{gid:gid for gid in TARGETS})
        c.records['1536']['options']=[{'source':'wrong'}]
        with self.assertRaisesRegex(ValueError,'partial target binding'):
            targets(c)


@unittest.skipUnless(os.environ.get('DISPLAY') or os.environ.get('REQUIRE_PET_TK'),'Tk display required')
class TkPartialTests(unittest.TestCase):
    def test_manual_positions_clear_old_pixels_and_do_not_skip(self):
        import tkinter as tk
        c,ref,g,_,_=fixture()
        plan=partial_plan(c,'1536',ref,[g])
        root=tk.Tk();self.addCleanup(root.destroy)
        w=PartialWindow(root,c,plan)
        root.update()
        self.assertEqual(len(w.canvas.find_all()),1)
        self.assertIn('已验证独立灰度帧',w.status.get())
        w.show(1);root.update()
        self.assertIsNone(w.photo)
        self.assertEqual(w.canvas.find_all(),())
        self.assertIn('编号缺失',w.status.get())
        self.assertEqual(c.decode_residual.call_count,1)
        w.show(0)
        c.decode_residual.side_effect=ValueError('synthetic corrupt frame')
        with self.assertRaisesRegex(ValueError,'corrupt frame'):
            w.show(0)
        self.assertIsNone(w.photo)
        self.assertEqual(w.canvas.find_all(),())
        self.assertIn('校验失败',w.status.get())
        self.assertFalse(hasattr(w,'play'))
        self.assertEqual(w.index,0)


if __name__=='__main__':unittest.main()
