import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import pet_visual_catalog_launch as launch
import pet_visual_catalog_display as display


class LaunchTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name)
        self.r123=root/'r123.zip';self.r123.write_bytes(b'123')
        self.base=root/'baseline.json';self.base.write_bytes(b'base')
        self.hf=root/'hf74.json';self.hf.write_bytes(b'hf')
        self.late=root/'splits';self.late.mkdir()
        self.split=self.late/'one.zip';self.split.write_bytes(b'zip')
        self.extra=self.late/'two.zip';self.extra.write_bytes(b'extra')
        self.r101=root/'r101.json';self.r101.write_bytes(b'tick')
        for name,value in dict(PINS={'one.zip':(3,'unused')},ADDITIONAL={'two.zip':(5,'unused')},
                               R123_BYTES=3,BASELINE_BYTES=4,
                               BASELINE=launch.sha256(b'base').hexdigest(),
                               HF74_BLOB=launch.sha1(b'blob 2\0hf').hexdigest()).items():
            p=patch.object(launch,name,value);p.start();self.addCleanup(p.stop)

    def report(self,**kwargs):
        return launch.preflight(self.r123,self.base,self.late,self.hf,**kwargs)

    def test_preflight_ready_is_not_hash_or_runtime_acceptance(self):
        q=self.report()
        self.assertTrue(q['ready_for_verified_load'])
        self.assertFalse(q['archive_hashes_verified'])
        self.assertFalse(q['private_runtime_verified'])
        self.assertEqual(q['inputs']['R123'],'LENGTH_ONLY')
        self.assertEqual(q['inputs']['baseline'],'IDENTITY_CHECKED')
        self.assertEqual(q['inputs']['HF74'],'IDENTITY_CHECKED')
        self.assertIsNone(q['official_species_count'])
        self.assertNotIn(str(self.temp.name),json.dumps(q))

    def test_reports_multiple_defects_without_loading(self):
        self.r123.unlink()
        self.extra.write_bytes(b'!')
        self.base.write_bytes(b'fake')
        self.hf.write_bytes(b'no')
        q=self.report()
        self.assertFalse(q['ready_for_verified_load'])
        self.assertEqual(q['inputs']['R123'],'MISSING_FILE')
        self.assertEqual(q['inputs']['two.zip'],'WRONG_LENGTH')
        self.assertEqual(q['inputs']['baseline'],'READ_OR_IDENTITY_FAILED')
        self.assertEqual(q['inputs']['HF74'],'READ_OR_IDENTITY_FAILED')

    def test_advisory_split_does_not_block_verified_loader(self):
        with patch.object(launch,'ADVISORY_SPLITS',{'two.zip'}):
            self.extra.unlink()
            q=self.report()
            self.assertTrue(q['ready_for_verified_load'])
            self.assertFalse(q['full_pinned_inventory_present'])
            self.assertEqual(q['advisory_split_inputs'],{'two.zip':'MISSING_FILE'})
            self.assertFalse(q['archive_hashes_verified'])

    def test_optional_timing_contract(self):
        for kw in ({'tick_ms':True},{'tick_ms':251,'r101':self.r101},
                   {'tick_ms':2},{'r101':self.r101}):
            self.assertFalse(self.report(**kw)['ready_for_verified_load'])
        with patch.object(launch,'verify_r101') as verify:
            self.assertTrue(self.report(tick_ms=2,r101=self.r101)['ready_for_verified_load'])
            verify.assert_called_once_with(self.r101)

    def test_alias_inputs_rejected(self):
        self.assertFalse(launch.preflight(self.split,self.base,self.late,self.hf)['ready_for_verified_load'])
        self.assertEqual(launch.preflight(self.split,self.base,self.late,self.hf)['inputs']['R123'],'ALIASED_INPUT')

    def test_candidate_receipt_failure_is_not_ignored(self):
        with patch.object(launch,'read_receipt',side_effect=ValueError('wrong digest')):
            self.assertEqual(self.report()['inputs']['relations'],'READ_OR_IDENTITY_FAILED')

    def test_display_entry_preflight_never_loads_assets(self):
        args=['catalog',str(self.r123),str(self.base),str(self.late),str(self.hf),'--preflight-only']
        with patch.object(sys,'argv',args),patch.object(display,'DisplayCatalog') as loader,contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(display.main(),0)
            self.assertTrue(json.loads(out.getvalue())['ready_for_verified_load'])
            loader.assert_not_called()
        self.extra.unlink()
        with patch.object(sys,'argv',args[:-1]),patch.object(display,'DisplayCatalog') as loader,contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(display.main(),2)
            self.assertFalse(json.loads(out.getvalue())['ready_for_verified_load'])
            loader.assert_not_called()


if __name__=='__main__':unittest.main()
