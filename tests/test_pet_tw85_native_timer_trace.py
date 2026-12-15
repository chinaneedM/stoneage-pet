import unittest
from tools.pet_tw85_native_timer_trace import load_replay,direct_calls,trace_after

class TimerTrace(unittest.TestCase):
    def test_replay_exact_digest(self):
        r=load_replay()
        self.assertEqual(r['compare_operand_counts'],{'memory':54,'register':204})
        self.assertEqual(len(r['import_sites']),6)
        self.assertTrue(all(not x['within_256_bytes'] for x in r['distance_only_triage']))
    def test_direct_thunk_and_bounded_post_call(self):
        # call 0x1010, mov [ecx+4], eax, ret
        body=bytes.fromhex('e80b000000894104c3')
        self.assertEqual(direct_calls(body,0x1000,0x1010),[0x1000])
        r=trace_after(body,0x1000,0x1005)
        self.assertEqual(r['decoded_count'],2)
        self.assertTrue(r['facts'][0]['reads_eax'])
        self.assertEqual(r['facts'][0]['relative_memory_operands'][0]['disp'],4)
        self.assertFalse(r['timer_return_data_flow_verified'])
    def test_stops_at_other_call(self):
        body=bytes.fromhex('e800000000c3')
        r=trace_after(body,0x1000,0x1000)
        self.assertEqual(r['decoded_count'],1)
        self.assertEqual(r['exits'][0]['reason'],'CALL_BOUNDARY')
