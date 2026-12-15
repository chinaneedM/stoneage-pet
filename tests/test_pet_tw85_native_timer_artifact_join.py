import unittest
from tools.pet_tw85_native_timer_artifact_join import decoded_sites,join
from tools.pet_tw85_native_timer_trace import DIGEST
from tools.pet_tw85_native_motion_recon import UNPACKED

class TimerJoin(unittest.TestCase):
    def test_decoded_only(self):
        p={'edges':[{'from':10,'to':12}],'exits':[{'rva':12,'reason':'RETURN'},{'rva':40,'reason':'OUTSIDE_FORWARD_WINDOW'}],
           'decoded_count':2,'start_rva':10,'window_end_rva':20}
        self.assertEqual(decoded_sites(p),{10,12})
        p['decoded_count']=3
        with self.assertRaises(ValueError): decoded_sites(p)
    def test_intersection_not_semantic_link(self):
        i={'rva':1,'import':'timeGetTime','kind':'call'}
        p={'edges':[{'from':10,'to':12}],'exits':[{'rva':12,'reason':'RETURN'}],
           'decoded_count':2,'start_rva':10,'window_end_rva':20,
           'facts':[{'rva':10,'operation':'cmp'}],'timer_return_data_flow_verified':False}
        r={'source_unpacked_sha256':UNPACKED,'replay_sha256':DIGEST,'timer_sites':1,
           'call_candidate_count':1,'sentinel_behavior_verified':False,'timer_units_verified':False,
           'sound_word_semantics_verified':False,'original_executable_executed':False,'new_pixels_recovered':0,
           'traces':[{'call_candidate_rva':1,'import_site':i,'post_call':p}]}
        q={'source_unpacked_sha256':UNPACKED,'timer_summary_from_log':{'timer_sites':1,'call_candidate_count':1,
           'traces':[{'caller':1,'import':'timeGetTime','decoded':2,'exits':p['exits']}]}}
        prior={'import_sites':[i],'compare_sites':[{'rva':10,'operand_kind':'memory'},{'rva':40,'operand_kind':'register'}]}
        j=join(r,q,prior)
        self.assertEqual(j['distinct_reached_compare_candidates'],1)
        self.assertEqual(j['distinct_unreached_compare_candidates'],1)
        self.assertFalse(j['semantic_link_verified'])
        p['facts'][0]['operation']='mov'
        with self.assertRaises(ValueError): join(r,q,prior)
