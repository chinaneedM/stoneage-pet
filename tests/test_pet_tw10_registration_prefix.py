"""Guard the registration receipt against conflating controller and auxiliary."""
import sys
from pathlib import Path
import unittest
from copy import deepcopy
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from pet_tw10_registration_prefix import expected, validate, SELECT_CALL

def sample():
    rows=[]
    for d in (0,0x1000):
        for v in (0,0xa5):
            c,cl,a,al=0x260000+d,0x270000+d,0x260200+d,0x270200+d
            cf,af=expected(c,cl,a,al)
            rows.append(dict(delta=d,dirty=v,controller_pointer=c,auxiliary_pointer=a,
                             controller=cf,auxiliary=af,registered_selector_args=[a,0,1],
                             selector_input_graphic=0,stop=SELECT_CALL,state_after=3))
    return rows

class RegistrationTests(unittest.TestCase):
    def test_valid(self):
        validate(sample())
    def test_alias(self):
        rows=sample()
        rows[0]["auxiliary_pointer"]=rows[0]["controller_pointer"]
        with self.assertRaisesRegex(ValueError,"alias"): validate(rows)
    def test_no_injected_state_zero(self):
        rows=sample()
        rows[0]["state_after"]=0
        with self.assertRaisesRegex(ValueError,"boundary"): validate(rows)
    def test_no_substituted_graphic(self):
        rows=sample()
        rows[0]["auxiliary"]["graphic"]=100297
        with self.assertRaisesRegex(ValueError,"fields"): validate(rows)
