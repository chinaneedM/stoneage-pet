import sys
from pathlib import Path
import unittest
from unittest.mock import Mock
from copy import deepcopy
from PIL import Image
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from pet_visual_catalog import Catalog, Window, option_seal
from pet_visual_catalog_residual import ResidualCatalog


class VisualCatalogTests(unittest.TestCase):
    def setUp(self):
        self.c=Catalog.__new__(Catalog)
        self.c.keys=['a'*64,'b'*64]
        self.c.records={self.c.keys[0]:dict(names=('烏力',),graphics=(100250,),options=[{'source':'tw10','paths':('frame.png',)}],baseline=True),
                        self.c.keys[1]:dict(names=('未核',),graphics=(100251,),options=[],baseline=False)}

    def test_search_preserves_unavailable(self):
        self.assertEqual(self.c.search(),self.c.keys)
        self.assertEqual(self.c.search('未核',True),[])
        self.assertEqual(self.c.search('100251'),self.c.keys[1:])
        self.assertEqual(self.c.search('AAAA'),self.c.keys[:1])

    def test_unknown_or_unavailable_refused(self):
        for h,i,j in [('missing',0,0),(self.c.keys[1],0,0),(self.c.keys[0],-1,0),(self.c.keys[0],0,1)]:
            with self.assertRaises(ValueError):self.c.frame(h,i,j)

    def test_r123_option_binding_rejects_cross_resource_and_path_before_read(self):
        c=self.c
        h,other=c.keys
        option=c.records[h]['options'][0]
        c._r123_admissions={option_seal(h,option)}
        c.z=Mock()
        for key,change in [(other,option),(h,dict(option,paths=('other.png',))),
                           (h,dict(option,source='cn50'))]:
            c.records[key]['options']=[change]
            with self.assertRaisesRegex(ValueError,'R123 option receipt binding'):
                c.frame(key,0,0)
            c.z.read.assert_not_called()

    def test_residual_binding_rejects_cross_resource_grade_and_metadata(self):
        c=ResidualCatalog.__new__(ResidualCatalog)
        h,other='a'*64,'b'*64
        option=dict(source='tw85_r10_boundary_residual',position=536,
                    graphic=100536,sequence_index=9,scope='strict',
                    paths=('frame.png',),residual_refs=[('split','frame.png',{'bitmap':1})])
        c._residual_admissions=set()
        c.admit_residual(h,option)
        c.decode_residual=Mock(return_value='decoded')
        c.records={h:{'options':[option]},other:{'options':[option]}}
        self.assertEqual(c.frame(h,0,0),'decoded')
        c.decode_residual.reset_mock()
        changed=deepcopy(option)
        changed['residual_refs'][0][2]['bitmap']=2
        for key,change in [(other,option),(h,changed),(h,dict(option,scope='bounded')),
                           (h,dict(option,sequence_index=10)),(h,dict(option,source='tw85_r9_residual'))]:
            c.records[key]['options']=[change]
            with self.assertRaisesRegex(ValueError,'residual option receipt binding'):
                c.frame(key,0,0)
            c.decode_residual.assert_not_called()

    def test_no_gameplay_fields(self):
        s=self.c.summary()
        self.assertEqual((s['resources'],s['playable'],s['unavailable'],s['options']),(2,1,1,1))
        self.assertFalse(s['gameplay_fields_required'])
        self.assertIsNone(s['official_species_count'])

    def test_preview_fit(self):
        im=Image.new('RGBA',(840,680))
        self.assertEqual(Window.fitted(im).size,(420,340))
        self.assertEqual(im.size,(840,680))
        self.assertEqual(Window.fitted(Image.new('RGBA',(20,30))).size,(20,30))

if __name__=='__main__':unittest.main()
