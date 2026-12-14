import sys
from pathlib import Path
import unittest
from PIL import Image
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from pet_visual_catalog import Catalog, Window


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
