"""Real Tk interaction on synthetic pixels; no private assets claimed."""
import sys
from pathlib import Path
import tkinter as tk
from types import SimpleNamespace
from dataclasses import dataclass
import time
import unittest
from PIL import Image

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from pet_desktop_module_host import PetDesktopWindow, open_catalog
from pet_module_runtime import PetModuleRuntime
from pet_visual_catalog import Catalog as VerifiedCatalog, option_seal

def option(name,graphic,source="tw10"):
    return dict(name=name,graphic=graphic,source=source,position=0,action=0,direction=0,
                paths=("frame0","frame1"),scope="FULL_TW10_SEQUENCE",duration_raw=32)

class Catalog(VerifiedCatalog):
    def __init__(self):
        self.records={"a"*64:dict(names=("unproven label",),options=[option("PC测试甲",100297)]),
                      "b"*64:dict(names=("unproven only",),options=[]),
                      "c"*64:dict(names=("PC测试乙",),options=[option("PC测试乙",100451),option("unproven inherited",100451,"tw85_r8")])}
        o=self.records['a'*64]['options'][0]
        seal=option_seal('a'*64,o)
        self._r123_admissions={seal}
        self._practice_tw10={('PET-000048',100297,'a'*64,0):seal}
        self.fail=False
    def frame(self,h,i,j):
        if self.fail:raise ValueError("fixture rejected")
        return Image.new("RGBA",(32,24),("red","blue")[j])

@dataclass(frozen=True)
class Id:
    value:int

def session():
    pets={}
    for i in (0,2):
        slot=Id(i)
        pets[slot]=SimpleNamespace(slot=slot,template_id=Id(113),variant_id=Id(119),
                state={"name":"fixture "+str(i),"level":1,"graphic_id":100297})
    return SimpleNamespace(player_state=SimpleNamespace(pets=pets,default_pet_slot=Id(2)))

class App:
    def __init__(self):self.saved={}
    def new_game(self,h):return session()
    def save_game(self,key,s):self.saved[key]=s
    def continue_game(self,key):return self.saved[key]

class HostTest(unittest.TestCase):
    def setUp(self):
        self.root=tk.Tk()
        self.catalog=Catalog()
        self.app=App()
        self.runtime=PetModuleRuntime(self.app,templates={})
        self.w=PetDesktopWindow(self.root,self.catalog,mode="synthetic fixture",runtime=self.runtime)
        self.root.update()
    def tearDown(self):
        if self.root.winfo_exists():self.w.close()
    def test_window_search_selection_timer_and_failed_frame(self):
        w=self.w
        self.assertEqual(len(w.visible),2)
        self.assertNotIn("unproven",str(w.list.get(0,"end")))
        w.select_resource("c"*64)
        self.assertNotIn("unproven",str(w.options["values"]))
        w.query.set("100297");self.root.update()
        self.assertEqual(w.visible,["a"*64])
        w.list.selection_set(0);w.choose_row()
        self.assertIsNone(w.option)
        w.select_option(0);self.root.update()
        self.assertEqual(len(w.canvas.find_all()),1)
        self.assertEqual(w.index,0)
        w.next_button.invoke();self.assertEqual(w.index,1)
        w.prev_button.invoke();self.assertEqual(w.index,0)
        w.play_button.invoke()
        deadline=time.monotonic()+2
        while w.index==0 and time.monotonic()<deadline:
            self.root.update();time.sleep(.003)
        self.assertEqual(w.index,1);self.assertIsNotNone(w.pending)
        w.query.set("not-found");self.root.update()
        self.assertEqual(w.visible,[]);self.assertIsNone(w.pending);self.assertIsNone(w.photo)
        w.query.set("");w.select_resource("a"*64);w.select_option(0)
        self.catalog.fail=True;w.step(1)
        self.assertIsNone(w.option);self.assertIsNone(w.pending);self.assertFalse(w.canvas.find_all())
    def test_roster_save_load_tab(self):
        w=self.w
        w.tabs.select(w.roster_tab);self.root.update()
        w.new_session()
        self.assertEqual(len(w.roster.get_children()),2)
        self.assertEqual([w.roster.item(i,"values")[0] for i in w.roster.get_children()],["1","3"])
        w.save_session()
        before=w.session
        w.new_session();self.assertIsNot(w.session,before)
        w.load_session();self.assertIs(w.session,before)
    def test_exact_practice_source_and_first_frame(self):
        w=self.w
        binding=dict(source='tw10',source_id='PET-000048',spr_sha256='a'*64,sequence_index=0)
        # An identical graphic and fingerprint alone must not select another row.
        for bad in ({**binding,'source_id':'wrong'},{**binding,'sequence_index':1},{**binding,'source':'hf74'}):
            with self.assertRaises(ValueError):w.open_practice_visual(bad,100297)
        with self.assertRaises(ValueError):w.open_practice_visual(binding,100451)
        w.open_practice_visual(binding,100297)
        self.assertEqual(w.h,'a'*64)
        self.assertEqual(w.option,0)
        self.assertEqual(w.index,0)
        self.assertIsNotNone(w.photo)
        w.step(1)
        self.assertEqual(w.index,1)
        self.catalog.fail=True
        with self.assertRaises(ValueError):w.open_practice_visual(binding,100297)
        self.assertIsNone(w.photo)
        self.assertIsNone(w.option)

    def test_late_practice_requires_exact_strict_plan(self):
        h='c'*64
        binding=dict(source='hf74',source_id='414',spr_sha256=h,sequence_index=0)
        o=option('fixture',100451,'tw85_r8')
        o.update(scope='TW85_STRICT_GRAYSCALE_SEQUENCE',late_plan={**binding,'graphic':100451})
        self.catalog.records[h]['options'].append(o)
        self.assertEqual(self.catalog.practice_option(binding,100451),2)
        o['scope']='BOUNDED'
        with self.assertRaises(ValueError):self.catalog.practice_option(binding,100451)
        o['scope']='TW85_STRICT_GRAYSCALE_SEQUENCE'
        self.catalog.records[h]['options'].append(dict(o))
        with self.assertRaises(ValueError):self.catalog.practice_option(binding,100451)

    def test_unadmitted_carrier_rejected(self):
        self.catalog.records["a"*64]["options"][0]["source"]="unsupported"
        another=tk.Toplevel(self.root)
        try:
            with self.assertRaises(ValueError):PetDesktopWindow(another,self.catalog,mode="fixture")
        finally:another.destroy()

if __name__=="__main__":unittest.main()
