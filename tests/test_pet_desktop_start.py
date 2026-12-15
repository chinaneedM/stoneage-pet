import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from pet_desktop_start import launch_inputs,ARCHIVE

class LaunchInputsTests(unittest.TestCase):
    def test_base_and_full_are_explicit(self):
        with TemporaryDirectory() as d:
            data=Path(d)
            base=launch_inputs(data,data/ARCHIVE,False)
            self.assertIsNone(base.hf74)
            self.assertIsNone(base.late_directory)
            self.assertEqual(base.baseline,data/"baseline.json")
            full=launch_inputs(data,data/ARCHIVE,True,data/"private")
            self.assertEqual(full.hf74,data/"HF74.json")
            self.assertEqual(full.late_directory,data/"private")
            self.assertFalse(full.allow_bounded)
            self.assertFalse(full.candidate_color)

if __name__=="__main__":unittest.main()
