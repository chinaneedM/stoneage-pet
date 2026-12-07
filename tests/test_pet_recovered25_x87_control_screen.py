import unittest
from tools.pet_recovered25_x87_control_screen import scan_text, screen


class TestX87ControlScreen(unittest.TestCase):
    def test_distinct_read_write_and_startup_edges(self):
        report=scan_text(
            "00401000 <_mainCRTStartup>:\n"
            "  401000: call 402000 <__controlfp>\n"
            "  401005: ret\n"
            "00402000 <__controlfp>:\n"
            "  402000: fnstcw WORD PTR [esp]\n"
            "  402004: fldcw WORD PTR [esp]\n"
            "  402008: ret\n"
            "00403000 <_other>:\n"
            "  403000: fninit\n"
            "  403002: ret\n",0x401000)
        self.assertEqual(report["write_count"],2)
        self.assertEqual(report["read_count"],1)
        self.assertEqual(report["startup_direct_graph_reaches_control_targets"],[0x402000])
        self.assertEqual(report["startup_direct_graph_reaches_write_functions"],[0x402000])
        self.assertFalse(report["historical_process_control_word_verified"])

    def test_no_writer_is_not_precision_proof(self):
        report=scan_text("00401000 <_main>:\n 401000: ret\n",0x401000)
        self.assertEqual(report["write_count"],0)
        self.assertFalse(report["historical_process_control_word_verified"])
        self.assertEqual(report["official_closures"],0)

    def test_wrong_source_fails(self):
        with self.assertRaisesRegex(ValueError,"fingerprint"):
            screen(b"invalid","")
