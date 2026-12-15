"""Real source-derived practice fixture and disk persistence; synthetic visuals only."""
import json,os,sys,tempfile,unittest
from pathlib import Path
import tkinter as tk
from tkinter import ttk
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from pet_desktop_practice import PracticeRoster,PracticePanel,SAVE_KEY
from tools.stoneage_singleplayer_persistence import encode_persistent_state

INPUT=Path(os.environ["PET_PRACTICE_INPUTS"])

class PracticeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)
        self.c=PracticeRoster.open(INPUT,self.path)
    def test_real_birth_growth_and_disk_restart(self):
        c=self.c
        self.assertEqual([p.slot for p in c.snapshot().pets],[0,1,2])
        self.assertEqual(c.snapshot().default_slot,2)
        self.assertEqual(c.actor(0).state["level"],1)
        c.award_one(0);self.assertEqual(c.actor(0).state["exp"],1)
        c.award_one(0);self.assertEqual(c.actor(0).state["level"],2)
        self.assertEqual(c.actor(2).state["level"],1)
        c.select(0)
        c.add(113);c.add(718)
        before=encode_persistent_state(c.session.player)
        with self.assertRaises(ValueError):c.add(113)
        with self.assertRaises(ValueError):c.award_one(0)
        self.assertEqual(encode_persistent_state(c.session.player),before)
        self.assertEqual(c.store.load(SAVE_KEY),before)
        new=PracticeRoster.open(INPUT,self.path)
        self.assertEqual(encode_persistent_state(new.session.player),before)
        new.remove(0);self.assertIsNone(new.snapshot().default_slot)
        new.reload();self.assertEqual(new.snapshot().pet_count,4)
    def test_save_failure_rolls_back(self):
        c=self.c;before=encode_persistent_state(c.session.player)
        class Refuse:
            def save(self,*args):raise OSError("fixture disk failure")
        c.session.store=Refuse()
        with self.assertRaises(OSError):c.add(113)
        self.assertEqual(encode_persistent_state(c.session.player),before)
        self.assertEqual(c.store.load(SAVE_KEY),before)
    def test_real_tk_panel_operations(self):
        root=tk.Tk()
        try:
            panel=ttk.Frame(root);panel.pack()
            opened=[]
            w=PracticePanel(panel,self.c,lambda binding,graphic:opened.append((binding,graphic)))
            root.update()
            w.table.selection_set("0");root.update()
            w.award();w.award()
            self.assertEqual(self.c.actor(0).state["level"],2)
            w.visual()
            self.assertEqual(opened,[(self.c.visual_binding(0),self.c.actor(0).state["graphic_id"])])
            w.select();self.assertEqual(self.c.snapshot().default_slot,0)
            w.load();self.assertEqual(self.c.snapshot().default_slot,0)
            w.add();self.assertEqual(len(w.table.get_children()),4)
        finally:root.destroy()
if __name__=="__main__":unittest.main()
