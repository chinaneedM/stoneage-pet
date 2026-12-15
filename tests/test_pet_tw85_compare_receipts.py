"""Replay independently retrieved TW85 metadata without reacquiring the client."""
from hashlib import sha1, sha256
import json
from pathlib import Path
import unittest


DATA = Path(__file__).resolve().parents[1] / "evidence/asset-comparison"


class CompareReceipts(unittest.TestCase):
    def test_archived_reports_match_the_same_two_candidates(self):
        manifest = json.loads((DATA / "tw85-native-compare-archive-r1.json").read_bytes())
        previous = json.loads((DATA / manifest["previous_observation"]).read_bytes())
        join = (DATA / "tw85-native-timer-compare-join-r1.json").read_bytes()
        reports = []
        for row, pr in zip(manifest["reports"], (925, 926), strict=True):
            self.assertEqual(row["pr"], pr)
            raw = (DATA / row["path"]).read_bytes()
            self.assertEqual(len(raw), row["bytes"])
            self.assertEqual(sha256(raw).hexdigest(), row["derived_json_sha256"])
            self.assertEqual(sha1(b"blob %d\0" % len(raw) + raw).hexdigest(), row["git_blob"])
            report = json.loads(raw)
            self.assertEqual(report["source_unpacked_sha256"], previous["source_unpacked_sha256"])
            self.assertEqual(report["source_unpacked_sha256"], manifest["source_unpacked_sha256"])
            self.assertIs(report["original_executable_executed"], False)
            self.assertIs(report["timer_units_verified"], False)
            self.assertIs(report["sentinel_behavior_verified"], False)
            self.assertEqual(report["new_pixels_recovered"], 0)
            reports.append(report)

        trace, earlier = reports
        for key in ("source_head", "accepted_merge", "source_run", "source_job", "artifact_id",
                    "artifact_zip_bytes", "artifact_zip_api_sha256", "derived_json_sha256"):
            self.assertEqual(manifest["reports"][0][key], previous[key])
        self.assertEqual(trace["join_sha256"], sha256(join).hexdigest())
        self.assertEqual(earlier["prior_report_sha256"], previous["derived_json_sha256"])
        self.assertIs(earlier["timer_return_data_flow_verified"], False)
        self.assertEqual(len(trace["hits"]), 2)
        for site, hit, prior, log in zip(json.loads(join)["joins"], trace["hits"],
                                         earlier["hits"], previous["logged_hits"], strict=True):
            pred = prior["predecessor"]
            self.assertEqual((site["caller_rva"], site["compare_rva"]),
                             (pred["caller_rva"], prior["compare_rva"]))
            self.assertEqual((hit["caller_rva"], hit["compare_rva"]),
                             (site["caller_rva"], site["compare_rva"]))
            self.assertEqual(log, dict(caller=hit["caller_rva"], compare=hit["compare_fact"],
                                       decoded=hit["decoded_count"], writes=hit["reaching_write_candidates"]))
            self.assertIs(hit["timer_return_data_flow_verified"], False)
            self.assertIs(hit["pet_frame_field_verified"], False)
            self.assertIs(pred["candidate_only"], True)
            self.assertIs(pred["register_lineage_proven"], False)
            self.assertIs(pred["unknown_external_incoming_edges_possible"], True)
