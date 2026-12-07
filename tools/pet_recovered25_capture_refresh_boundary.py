"""Observe loyalty until the original WORLD37 capture handler returns."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import stoneage_world37_capture_tail_source as full_capture
from tools.pet_recovered25_initial_loyalty_notice import COMPLIANCE, STATUS_SENDER

RECEIPT_SHA256 = "f17cf49f725544a431ef42aefefc6bef5fd69f55966d83051a80550715858b3e"


class LoyaltyTail(full_capture.Tail):
    def __init__(self, take, target_key, actor_items, **options):
        super().__init__(target_key, actor_items, **options)
        self.take = take
        self.loyalty_events = []
        self.pending_compliance = None
        self.allocated_pet = None

    def loyalty(self, actor):
        work = full_capture.char(actor) + capture.WORK_OFFSET
        return {"character": actor, "owner": self.get(work + 4 * 83)[0],
                "fixed_ai": self.get(work + 4 * 36)[0]}

    def observe(self, address):
        from unicorn.x86_const import UC_X86_REG_ESP

        super().observe(address)
        if self.pending_compliance and address == self.pending_compliance[0]:
            _, actor = self.pending_compliance
            self.loyalty_events.append({"event": "compliance_return", **self.loyalty(actor)})
            self.pending_compliance = None
        if address == COMPLIANCE:
            if self.pending_compliance is not None:
                raise AssertionError("unexpected nested capture compliance")
            stack = self.cpu.reg_read(UC_X86_REG_ESP)
            ret, actor = self.get(stack, 2)
            insn = self.take(ret - 5, 5)
            if insn[0] != 0xE8 or ret + struct.unpack_from("<i", insn, 1)[0] != COMPLIANCE:
                raise AssertionError("capture compliance did not enter from a checked direct call")
            snapshot = self.loyalty(actor)
            self.loyalty_events.append({"event": "compliance_call", "call_va": ret - 5, **snapshot})
            self.pending_compliance = ret, actor
            if self.allocated_pet is None and ret - 5 == 0x469257:
                self.allocated_pet = actor
        if address == STATUS_SENDER and self.allocated_pet is not None:
            stack = self.cpu.reg_read(UC_X86_REG_ESP)
            owner, payload = self.get(stack + 4, 2)
            raw = bytes(self.cpu.mem_read(payload, 4)).split(b"\0", 1)[0]
            if owner != capture.ACTOR or len(raw) != 2 or raw[:1] not in (b"K", b"W"):
                raise AssertionError("unexpected status category for the observed captured pet")
            self.loyalty_events.append({
                "event": "status_request", "category": raw.decode("ascii"),
                **self.loyalty(self.allocated_pet),
            })


def derive(archive, exe):
    raw = exe.read_bytes()
    receipt_raw = full_capture.REPORT.read_bytes()
    if hashlib.sha256(receipt_raw).hexdigest() != RECEIPT_SHA256:
        raise ValueError("accepted complete-capture receipt fingerprint mismatch")
    receipt = json.loads(receipt_raw)
    _, take, _, _, _ = capture.original_image(raw, full_capture.SYMBOLS | capture.SYMBOLS)
    capture.verify_archive(archive, receipt["source_member"], raw)
    cases = {}
    for name, prior in receipt["cases"].items():
        if not prior["started_at_original_function_entry"]:
            continue
        inventory = {
            slot: (index, item) for slot, index, item in prior["initial_actor_item_ids_by_slot"]
        }
        observer = LoyaltyTail(
            take, prior["target_key_53"], inventory, wild_seated=prior["initial_wild_seated"],
            battle_active=prior["initial_battle_active"], from_entry=True,
            actor_work_146=prior["entry_actor_work_146"], target_work_83=prior["entry_target_work_83"],
        )
        trace = capture.replay(
            take, prior["roster_before"], prior["initial_pet_pool_used"],
            modifier=prior["score_modifier"], level=prior["target_level"],
            hp_mp=(25, 20), tail=observer,
        )
        expected = {key: prior[key] for key in trace["tail"]}
        if trace["tail"] != expected or any(trace[key] != prior[key] for key in (
            "roster_after", "endpoint", "created_character", "fixture_call_counts",
        )) or trace["result_flag"] != prior["capture_result_flag"]:
            raise AssertionError(f"accepted capture behavior changed for {name}")
        if observer.pending_compliance:
            raise AssertionError(f"compliance was still active at the return of {name}")
        created = trace["created_character"]
        snapshot = None if created < 0 else observer.loyalty(created)
        cases[name] = {
            "capture_result": trace["result_flag"],
            "events": observer.loyalty_events,
            "captured_record_at_return": snapshot,
        }
    if len(cases) != 9:
        raise AssertionError("unexpected full-entry capture fixture census")
    return {
        "schema": "stoneage.pet.recovered25.capture_refresh_boundary.r1",
        "archive_sha256": capture.ARCHIVE_SHA,
        "source_exe_sha256": capture.EXE_SHA,
        "accepted_capture_receipt_sha256": RECEIPT_SHA256,
        "complete_capture_cases": cases,
        "network_notice_senders_stubbed": True,
        "first_refresh_after_return_verified": False,
        "full_original_process_started": False,
        "original_assets_published": False,
        "official_closures": 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
