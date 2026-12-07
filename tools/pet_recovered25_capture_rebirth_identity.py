"""Extend accepted WORLD36 native capture replay by exactly field 79.

The existing shared governance replay executes native allocation/default
template/ownership/compliance with controlled external fixtures. Its original
report is immutable. Add a nonzero wild sentinel to test that the captured
rebirth count is initialized, not copied from the wild record. Do not claim
the same behavior for reward, fusion, transfer or historical official builds.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture


def derive(archive, exe):
    old = json.loads(capture.REPORT.read_bytes())
    if sha256(exe.read_bytes()).hexdigest() != capture.EXE_SHA:
        raise ValueError("native executable fingerprint mismatch")
    if 79 in capture.FIELDS:
        raise ValueError("existing WORLD36 field scope changed")
    # WORLD36 seeds each wild FIELDS value with 1000+key and reads each
    # listed field from the newly allocated record. Extending the tuple
    # injects wild key 79=1079 and records the actual created value.
    original_fields = capture.FIELDS
    try:
        capture.FIELDS = (*original_fields, 79)
        actual = capture.derive(archive, exe)
    finally:
        capture.FIELDS = original_fields
    _, take, _, _, _ = capture.original_image(exe.read_bytes(), capture.SYMBOLS)
    default_value, = struct.unpack("<i", take(capture.FALLBACK + 4 + 79*4, 4))
    if default_value != 0:
        raise AssertionError(f"unexpected actual fallback field 79: {default_value}")
    rows = []
    for name, case in actual["cases"].items():
        trace = case["trace"]
        baseline = old["cases"][name]["trace"]
        new_pet = trace.get("pet")
        if new_pet is not None:
            fields = new_pet["fields"]
            found = [value for key, value in fields if key == 79]
            if found != [default_value]:
                raise AssertionError(f"{name}: native created field 79={found}")
            new_pet["fields"] = [row for row in fields if row[0] != 79]
            owner = {"index": new_pet["owner_work_83"], "key": new_pet["owner_account"],
                     "name": new_pet["owner_name"]}
            row = {"case": name, "success": True, "slot": trace["staged"]["slot"],
                   "rebirth_count": found[0], "owner": owner}
        else:
            row = {"case": name, "success": False, "rebirth_count": None, "owner": None}
        if trace != baseline:
            raise AssertionError(f"{name}: pre-existing WORLD36 trace drift")
        rows.append(row)
    if len(rows) != 6 or sum(r["success"] for r in rows) != 3:
        raise AssertionError("WORLD36 fixture census drift")
    return {"schema": "stoneage.pet.recovered25.capture_rebirth_identity.r1",
            "source_exe_sha256": capture.EXE_SHA,
            "governance_commit": "46eb236dc5722b808f5d3f8a8ecba273fc924e3f",
            "world36_receipt_blob": "57188e87663adc8c26791adc38840fe51f2f60f7",
            "world36_replay_blob": "1c490aea7548f7506e44473623aecd9e17799b19",
            "requested_default_template": capture.TEMPLATE_ID,
            "fallback_va": capture.FALLBACK,
            "fallback_field_79": default_value,
            "wild_field_79_sentinel": 1079,
            "prior_case_traces_unchanged": len(rows),
            "cases": rows, "native_capture_replay_executed": True,
            "full_original_process_started": False,
            "historical_official_deployment_verified": False,
            "reward_or_transfer_verified": False,
            "original_assets_published": False, "official_closures": 0}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--exe", type=Path, required=True)
    args = p.parse_args()
    print(json.dumps(derive(args.archive, args.exe), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
