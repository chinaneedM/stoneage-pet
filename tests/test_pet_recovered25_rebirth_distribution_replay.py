import unittest
from tools.pet_recovered25_rebirth_distribution_replay import distribute,fixtures


class TestRebirthDistribution(unittest.TestCase):
    def test_independent_truncation(self):
        self.assertEqual(distribute((25,)*4,(25,)*4,100,103),(25,)*4)
    def test_clamped_denominator_not_clamped_components(self):
        self.assertEqual(distribute((25,)*4,(50,)*4,150,111),(30,)*4)
        self.assertEqual(distribute((25,)*4,(50,)*4,200,111),(27,)*4)
    def test_asymmetric_weighted_roles(self):
        self.assertEqual(distribute((1,0,0,0),(0,1,0,0),1,100),(80,20,0,0))
    def test_zero_denominator_is_not_repaired(self):
        with self.assertRaisesRegex(ValueError,"zero denominator"):
            distribute((0,)*4,(0,)*4,0,100)
    def test_fixture_bounds(self):
        self.assertGreater(len(set(fixtures())),50)
        for a,b,d,n in fixtures():
            self.assertEqual(len(distribute(a,b,d,n)),4)
