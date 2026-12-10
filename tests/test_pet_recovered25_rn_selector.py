import unittest
from tools.stoneage_enemy_ai_model import EnemyAiTarget, resolve_common_normal_enemy_ai
from tools.pet_recovered25_rn_selector import (
    PROFILE, DENOM, MAX_WEIGHT, bucket, parse_candidate, select_recovered25,
)

T=(EnemyAiTarget(0,"owner","player",40),EnemyAiTarget(5,"pet","pet",20))
LOW=DENOM//4
HIGH=3*DENOM//4

class Recovered25SelectorTests(unittest.TestCase):
    def s(self,opt,draws,targets=T,**kw):
        return select_recovered25(opt,targets,raw_draws=draws,
                                  profile=kw.pop("profile",PROFILE),**kw)
    def test_bucket_endpoints(self):
        for span in (1,2,3,4,21,MAX_WEIGHT):
            self.assertEqual(bucket(0,span),0)
            self.assertEqual(bucket(DENOM-1,span),span-1)
            for k in (0,span//2,span-1):
                lower=(k*DENOM+span-1)//span
                self.assertEqual(bucket(lower,span),k)
                if lower:
                    self.assertEqual(bucket(lower-1,span),k-1)
        for bad in (-1,DENOM,True,1.0):
            with self.assertRaises(ValueError):bucket(bad,2)
    def test_replay_23_calibrated_observations(self):
        # Independent observed decision labels from accepted native receipt.
        trials=[("guard","gu:1",(0,),"guard",None),
                ("escape","es:1",(0,),"escape",None),
                ("random_low","at:1;1;1",(0,LOW),"attack",0),
                ("random_high","at:1;1;1",(0,HIGH),"attack",5)]
        for selector,preferred,other in ((2,0,5),(3,5,0)):
            base=f"at:1;1;{selector}"
            random_draw=HIGH if other==5 else LOW
            for label,rn in (("absent",None),("two",2),("three",3)):
                opt=base if rn is None else base+"|rn:"+str(rn)
                trials += [(f"hp{selector}:{label}:prefer",opt,(0,HIGH),"attack",preferred),
                           (f"hp{selector}:{label}:random",opt,(0,0,random_draw),"attack",other)]
            for label,rn in (("empty",""),("zero","0")):
                trials.append((f"hp{selector}:{label}:random",base+"|rn:"+rn,
                              (0,HIGH,random_draw),"attack",other))
        source="at:20;1;1|gu:0|es:1|wa:0;0;0;0;0;0;0;"
        trials += [("source_attack_low",source,(0,LOW),"attack",0),
                   ("source_attack_high",source,(0,HIGH),"attack",5),
                   ("source_escape_interior",source,(2100000000,),"escape",None)]
        self.assertEqual(len(trials),23)
        for name,opt,draws,kind,target in trials:
            with self.subTest(name=name):
                got=self.s(opt,draws)
                self.assertEqual((got.decision.kind,got.decision.target_slot),(kind,target))
                self.assertEqual(tuple(x[1] for x in got.draws),draws)
    def test_absent_not_equivalent_to_explicit_zero(self):
        self.assertEqual(self.s("at:1;1;2",(0,HIGH)).decision.target_slot,0)
        self.assertEqual(self.s("at:1;1;2|rn:",(0,HIGH,HIGH)).decision.target_slot,5)
        with self.assertRaises(ValueError):
            self.s("at:1;1;2|rn:0",(0,HIGH))
    def test_strict_inputs(self):
        for opt in ("at:1;2;1","at:1;1;4","at:1;1;2|rn:1","at:1;1;2|rn:-1",
                    "at:1;1;2|rn:2|rn:3","at:1;1;2|zz:0","at:1;1;","at:65537;1;1",
                    "wa:1;1;1;1;1;1;1;1"):
            with self.subTest(opt=opt),self.assertRaises(ValueError):parse_candidate(opt)
        for draws in ((),(0,),(0,LOW,0),(0,DENOM)):
            with self.assertRaises(ValueError):self.s("at:1;1;1",draws)
        with self.assertRaises(ValueError):self.s("gu:1",(0,),profile="other")
        with self.assertRaises(ValueError):self.s("gu:1",(0,),action_condition_nonempty=True)
        with self.assertRaises(ValueError):self.s("at:1;1;1",(0,0),targets=(T[0],T[0]))
    def test_target_edges(self):
        tied=(EnemyAiTarget(5,"b","pet",40),T[0])
        self.assertEqual(self.s("at:1;1;2",(0,HIGH),tied).decision.target_slot,0)
        self.assertEqual(self.s("at:1;1;3",(0,HIGH),tied).decision.target_slot,0)
        hidden=(EnemyAiTarget(0,"dead","player",0,False),
                EnemyAiTarget(5,"rescue","pet",20,True,True),T[0])
        self.assertEqual(self.s("at:1;1;1",(0,),hidden[:2]).reason,"no_target")
        self.assertEqual(self.s("at:1;1;1",(0,DENOM-1),T[1:]).decision.target_slot,5)
    def test_skill_intent_and_no_decision_are_separate(self):
        for slot in (0,6):
            w=["0"]*7;w[slot]="1"
            result=self.s("at:0;1;1|wa:"+";".join(w),(0,0))
            self.assertEqual((result.decision.kind,result.decision.skill_slot,result.reason),
                             ("skill",slot,"skill_intent_only"))
        self.assertEqual(self.s("ma:1",(0,)).reason,"magic_unverified")
        self.assertEqual(self.s("gu:0",()).reason,"zero_weight")
    def test_common_model_stays_unchanged(self):
        with self.assertRaises(ValueError):
            resolve_common_normal_enemy_ai("at:1;1;2|rn:0",T,mode_roll=0)
        self.assertEqual(resolve_common_normal_enemy_ai("at:1;1;2",T,mode_roll=0).target_slot,0)
if __name__=="__main__":unittest.main()
