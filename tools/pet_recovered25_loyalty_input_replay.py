"""Follow raw loyalty fields through capture and the rebirth compliance call.

The rebirth caller/setter sequence and the compliance routine use separate
controlled x86 contexts. Transfer the fields the caller wrote to the captured
record before re-entering the pinned native compliance routine.
"""
import argparse
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_loyalty_model import visible_loyalty
from tools.pet_recovered25_native_loyalty_probe import Observer
from tools.pet_recovered25_rebirth_npc_caller_replay import replay as replay_rebirth

ROOT = Path(__file__).resolve().parents[1]
REBIRTH = ROOT / "evidence/source-screen/recovered25-rebirth-native-chain-replay.json"
COMPLIANCE = 0x438840
CAPTURE_COMPLIANCE_RETURN = 0x46925C
OWNER_LEVEL, EFFECTIVE_CHARM, OWNER_TRANSMIGRATION = 80, 1, 1

CASES = {
    "first_718": (100, 0),
    "first_401": (200, 0),
    "second_401": (200, 1000),
    "scan_later_valid": (200, -1000),
    "same_id_multiple_slots": (0, 500),
}


class LoyaltyFields(Observer):
    def __init__(self, modai, variable_ai):
        self.modai = modai
        self.variable_ai = variable_ai
        self.captured = None
        self.entries = []
        self.after_compliance = None

    def initialize(self, cpu):
        super().initialize(cpu)
        wild = capture.CHAR_TABLE + capture.WILD * capture.CHAR_STRIDE
        owner = capture.CHAR_TABLE + capture.ACTOR * capture.CHAR_STRIDE
        self.put(wild + 4 + 17 * 4, self.modai)
        self.put(wild + 4 + 18 * 4, self.variable_ai)
        self.put(owner + 4 + 8 * 4, OWNER_LEVEL)
        self.put(owner + 4 + 79 * 4, OWNER_TRANSMIGRATION)
        self.put(owner + capture.WORK_OFFSET + 34 * 4, EFFECTIVE_CHARM)

    def snapshot(self):
        record = capture.CHAR_TABLE + self.captured * capture.CHAR_STRIDE
        return {
            "level": self.get(record + 4 + 8 * 4),
            "modai": self.get(record + 4 + 17 * 4),
            "variable_ai": self.get(record + 4 + 18 * 4),
            "owner_index": self.get(record + capture.WORK_OFFSET + 83 * 4),
            "fixed_ai": self.get(record + capture.WORK_OFFSET + 36 * 4),
        }

    def observe(self, address):
        from unicorn.x86_const import UC_X86_REG_ESI, UC_X86_REG_ESP

        if address == COMPLIANCE:
            target = self.get(self.cpu.reg_read(UC_X86_REG_ESP) + 4)
            if self.captured is None:
                self.captured = target
            if target != self.captured:
                raise AssertionError("compliance entered for a different record")
            self.entries.append(self.snapshot())
        if address == CAPTURE_COMPLIANCE_RETURN:
            if self.cpu.reg_read(UC_X86_REG_ESI) != self.captured:
                raise AssertionError("capture returned with a different record")
            self.after_compliance = self.snapshot()

    def result(self):
        if len(self.entries) != 1 or self.after_compliance is None:
            raise AssertionError("capture compliance must run once")
        return {
            "before_compliance": self.entries[0],
            "after_compliance": self.after_compliance,
            "after_attachment": self.snapshot(),
        }

    def rebirth_compliance(self, writes, call_args):
        from unicorn.x86_const import (
            UC_X86_REG_EBP, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_FPCW,
            UC_X86_REG_FPSW,
        )

        # These are the character-int setters executed by GetNewPet before its
        # compliance call. Its EXP callback remains a controlled boundary.
        if set(writes) != {8, 13, 14, 15, 16, 23, 61, 65} or writes[8] != 1:
            raise AssertionError("unexpected native setters before rebirth compliance")
        record = capture.CHAR_TABLE + self.captured * capture.CHAR_STRIDE
        for field, value in writes.items():
            self.cpu.mem_write(record + 4 + field * 4, struct.pack("<I", value & 0xFFFFFFFF))
        before = self.snapshot()
        if before["owner_index"] != capture.ACTOR:
            raise AssertionError("rebirth fixture must start with a bound owner")
        sp = capture.STACK + 0x5000
        stop = capture.SUCCESS_END
        self.cpu.mem_write(sp, struct.pack("<Ii2i", stop, self.captured, *call_args))
        for register, value in ((UC_X86_REG_ESP, sp), (UC_X86_REG_EBP, 0),
                                (UC_X86_REG_FPCW, 0x037F), (UC_X86_REG_FPSW, 0)):
            self.cpu.reg_write(register, value)
        self.cpu.emu_start(COMPLIANCE, stop, count=32000)
        if (self.cpu.reg_read(UC_X86_REG_EIP) != stop
                or self.cpu.reg_read(UC_X86_REG_ESP) != sp + 4
                or len(self.entries) != 2 or self.entries[-1] != before):
            raise AssertionError("rebirth compliance did not return from the owned record")
        return {"before": before, "after": self.snapshot()}


def derive(archive, exe):
    raw = exe.read_bytes()
    _, take, _, _, _ = capture.original_image(raw, capture.SYMBOLS)
    world36 = json.loads(capture.REPORT.read_bytes())
    capture.verify_archive(archive, world36["source_member"], raw)
    cases = {}

    def observe_rebirth(name, writes, call_args):
        modai, variable_ai = CASES[name]
        observer = LoyaltyFields(modai, variable_ai)
        trace = capture.replay(take, [3, 4, -1, 6, -1], [3, 4, 6],
                               level=2, hp_mp=(1, 1), tail=observer)
        if trace["result_flag"] != 1 or trace["created_character"] != observer.captured:
            raise AssertionError("capture did not create the observed target")
        capture_values = trace["tail"]
        rebirth_values = observer.rebirth_compliance(writes, call_args)
        for snapshot in (*capture_values.values(), *rebirth_values.values()):
            if (snapshot["modai"], snapshot["variable_ai"]) != (modai, variable_ai):
                raise AssertionError("native path changed the loyalty inputs")
        if capture_values["after_attachment"]["owner_index"] != capture.ACTOR:
            raise AssertionError("ordinary capture did not bind the owner")
        if capture_values["after_attachment"]["fixed_ai"] != capture_values["after_compliance"]["fixed_ai"]:
            raise AssertionError("capture attachment changed the calculated loyalty")
        after = rebirth_values["after"]
        expected = visible_loyalty(
            owner_level=OWNER_LEVEL, effective_charm=EFFECTIVE_CHARM,
            pet_level=after["level"], modai=modai, variable_ai=variable_ai,
            owner_valid=True, owner_transmigration=OWNER_TRANSMIGRATION,
        )
        if after["fixed_ai"] != expected or after["owner_index"] != capture.ACTOR:
            raise AssertionError(f"rebirth compliance differed from loyalty projection: {after}")
        cases[name] = {"capture": capture_values, "rebirth_compliance": rebirth_values}

    replayed = replay_rebirth(raw, native_creation=True, observe_compliance=observe_rebirth)
    if json.loads(json.dumps(replayed)) != json.loads(REBIRTH.read_bytes()):
        raise AssertionError("accepted rebirth chain drift")
    if set(cases) != set(CASES):
        raise AssertionError("unexpected census of successful rebirth fixtures")
    return {
        "schema": "stoneage.pet.recovered25.loyalty_input_replay.r1",
        "archive_sha256": capture.ARCHIVE_SHA,
        "source_exe_sha256": capture.EXE_SHA,
        "owner_level": OWNER_LEVEL,
        "owner_effective_charm": EFFECTIVE_CHARM,
        "owner_transmigration": OWNER_TRANSMIGRATION,
        "scope": "composed native capture, original rebirth caller, and owned-record compliance",
        "natural_wild_birth_verified": False,
        "full_original_process_started": False,
        "historical_official_deployment_verified": False,
        "original_assets_published": False,
        "official_closures": 0,
        "cases": cases,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
