"""Public synthetic integrated-window checks; no private package loaded."""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from PIL import Image

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from pet_visual_catalog_acceptance import representative_options, exercise, verify_full_census
from pet_visual_catalog_boundary import BOUNDED_SCOPE
from pet_partial_frame_audit import TARGETS, VALID, MISSING, GEOMETRY
from pet_visual_catalog import Catalog


def options(source='tw10',scope='FULL_TW10_SEQUENCE',n=3):
    return dict(source=source,scope=scope,paths=tuple(str(i) for i in range(n)),position=1,
                graphic=100250,name='fixture',action=0,direction=0,duration_raw=100)


class SyntheticCatalog:
    tick_ms=None
    candidate_color=False
    allow_bounded=False
    def __init__(self):
        self.records={'a':dict(names=('a',),graphics=(100250,),options=[options(n=1),options()]),
                      'b':dict(names=('b',),graphics=(100251,),options=[options('cn50','PRESERVED_PREVIEW',1)])}
        self.hf74={}
        for gid in TARGETS:
            self.hf74[gid]=dict(spr_sha256=gid,graphic=int(gid))
            self.records[gid]=dict(names=(gid,),graphics=(int(gid),),options=[])
        self.keys=sorted(self.records)
        self.relation_index=Mock()
        self.relation_index.lookup.side_effect=lambda h:dict(h=h)
    search=Catalog.search
    def frame(self,h,i,j):
        return Image.new('RGBA',(4,4),(j+20,30,40,255))


class AcceptanceTests(unittest.TestCase):
    def test_representation_keeps_scope_separate_and_prefers_multiframe(self):
        c=SyntheticCatalog()
        c.records['a']['options'].append(options('tw10',BOUNDED_SCOPE,2))
        rows=representative_options(c)
        self.assertEqual(rows[('tw10','FULL_TW10_SEQUENCE')],('a',1))
        self.assertEqual(rows[('tw10',BOUNDED_SCOPE)],('a',2))
        self.assertEqual(len(rows),3)
        c.records['b']['options'][0]['paths']=()
        with self.assertRaisesRegex(ValueError,'empty playable'):
            representative_options(c)

    def test_census_does_not_accept_partial_sample(self):
        c=Mock()
        c.allow_bounded=False
        c.summary.return_value=dict(resources=1353,strict_playable=1342,playable=1342,options=31017,
                                    source_options={'tw10':6944})
        with self.assertRaisesRegex(ValueError,'partial census'):
            verify_full_census(c,dict(partial_position_checks={VALID:59,MISSING:17,GEOMETRY:2}))
        with self.assertRaisesRegex(ValueError,'missing source'):
            verify_full_census(c,dict(partial_position_checks={VALID:60,MISSING:17,GEOMETRY:2},
                                      source_scope_frame_checks={}))
        self.assertEqual(verify_full_census(c,dict(partial_position_checks={VALID:60,MISSING:17,GEOMETRY:2},
                             source_scope_frame_checks={'tw10 | FULL_TW10_SEQUENCE':3}))['options'],31017)

    @unittest.skipUnless(os.environ.get('DISPLAY') or os.environ.get('REQUIRE_PET_TK'),'Tk required')
    def test_actual_integrated_window_switches_sources_and_partial_positions(self):
        c=SyntheticCatalog()
        def plan(cat,gid,reference,graphics):
            rows=[dict(index=0,status=VALID,source_fields=[10,0,0,0]),
                  dict(index=1,status=MISSING,source_fields=[None,0,0,0]),
                  dict(index=2,status=GEOMETRY,source_fields=[11,0,0,0],geometry=[4,-1])]
            return (dict(group=int(gid),graphic=int(gid),action=0,direction=0,duration_raw=100,
                         frames=rows,playable=False),[None]*3)
        def frame(cat,plan,index):
            return Image.new('RGBA',(4,4),(20,30,40,255)) if index==0 else None
        with patch('pet_visual_catalog_display.describe',return_value='synthetic relation'), \
             patch('pet_visual_catalog_display.partial_plan',side_effect=plan), \
             patch('pet_visual_catalog_partial.read_position',side_effect=frame), \
             patch('pet_visual_catalog_acceptance.read_position',side_effect=frame):
            result=exercise(c)
        self.assertEqual(result['source_scope_frame_checks'],{'cn50 | PRESERVED_PREVIEW':1,'tw10 | FULL_TW10_SEQUENCE':3})
        self.assertEqual(result['timer_intervals_ms'],{'tw10 | FULL_TW10_SEQUENCE':100})
        self.assertEqual(result['partial_position_checks'],{VALID:4,MISSING:4,GEOMETRY:4})
        self.assertFalse(result['framebuffer_compared'])
        self.assertFalse(result['original_renderer_verified'])


if __name__=='__main__':unittest.main()
