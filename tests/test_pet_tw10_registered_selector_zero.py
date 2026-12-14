import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from pet_tw10_registered_selector_zero import validate, SELECTOR, RET

def sample():
    return [dict(delta=d,dirty=v,controller=0x260000+d,auxiliary=0x260200+d,
                 controller_link=0x270000+d,auxiliary_link=0x270200+d,
                 input_graphic=0,input_state=3,entry=SELECTOR,steps=[SELECTOR],
                 reason="undeclared_data",stop=SELECTOR+4,denied_access=[SELECTOR+4,1,4,False],
                 selector_return=None,outer_prefix_stop=None)
            for d in (0,0x1000) for v in (0,0xa5)]

class RegisteredZeroTests(unittest.TestCase):
    def test_boundary(self):
        validate(sample())
    def test_unexecuted(self):
        rows=sample();rows[0]["steps"]=[]
        with self.assertRaisesRegex(ValueError,"no executed"):validate(rows)
    def test_fake_return(self):
        rows=sample();rows[0]["selector_return"]=0
        with self.assertRaisesRegex(ValueError,"boundary"):validate(rows)
    def test_wrong_graphic(self):
        rows=sample();rows[0]["input_graphic"]=100297
        with self.assertRaisesRegex(ValueError,"identity"):validate(rows)
    def test_return(self):
        rows=sample()
        for r in rows:r.update(reason="returned",stop=RET,denied_access=None,
                                selector_return=0,outer_prefix_stop=0x4362db)
        validate(rows)
