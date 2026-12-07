import unittest
from tools.pet_recovered25_rebirth_binary_screen import screen,screen_disassembly,trace_calculation,trace_distribution,trace_creation,trace_caller_transition


class TestPetRebirthBinaryScreen(unittest.TestCase):
    def test_distinguishes_real_entry_and_offset_label(self):
        report=screen_disassembly(
            "00401000 <_NPC_PetTransManGetAns>:\n"
            "  401000: fld1\n"
            "00401002 <_NPC_PetTransManGetAns+0x2>:\n"
            "  401002: idiv ecx\n"
            "  401004: ret\n"
            "00402000 <_GetNewPet>:\n"
            "  402000: ret\n"
            "00403000 <_Caller>:\n"
            "  403000: call 401000 <_NPC_PetTransManGetAns>\n"
            "  403005: ret\n")
        self.assertEqual(report["exact_symbol_entries"]["NPC_PetTransManGetAns"],[0x401000])
        self.assertEqual(report["exact_symbol_entries"]["GetNewPet"],[0x402000])
        self.assertEqual(report["incoming_direct_call_count"],1)
        calc=report["candidate_functions"][0]
        self.assertEqual(calc["instruction_count"],3)
        self.assertEqual(calc["floating_point_instruction_count"],1)
        self.assertEqual(calc["integer_division_instruction_count"],1)
        self.assertFalse(report["native_rebirth_formula_verified"])
        self.assertEqual(report["official_closures"],0)

    def test_missing_symbol_is_not_official_closure(self):
        report=screen_disassembly("00401000 <_Unrelated>:\n  401000: ret\n")
        self.assertEqual(report["candidate_functions"],[])
        self.assertFalse(report["native_rebirth_execution_verified"])
        self.assertFalse(report["official_deployment_verified"])

    def test_wrong_executable_rejected(self):
        with self.assertRaisesRegex(ValueError,"fingerprint"):
            screen(b"wrong source","")

    def test_trace_rejects_unpinned_symbol_set(self):
        with self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
            trace_calculation('00401000 <_Unrelated>:\n 401000: ret')

    def test_distribution_rejects_missing_function_identity(self):
        with self.assertRaisesRegex(ValueError,"distribution function identity missing"):
            trace_distribution("")

    def test_creation_trace_requires_pinned_function(self):
        with self.assertRaisesRegex(ValueError,"creation function missing"):
            trace_creation("")
        with self.assertRaisesRegex(ValueError,"creation function identity drift"):
            trace_creation("0046e190 <_GetNewPet>:\n 46e190: ret")

    def test_transition_caller_identity_is_required(self):
        with self.assertRaisesRegex(ValueError,"transition caller missing"):
            trace_caller_transition("")
        with self.assertRaisesRegex(ValueError,"transition caller fingerprint drift"):
            trace_caller_transition("004c1a60 <_NPC_PetTransManStatus>:\n 4c1a60: ret")
