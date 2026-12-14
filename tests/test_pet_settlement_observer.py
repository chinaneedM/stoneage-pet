"""Public #786 records exercise the notification boundary without invoking gameplay."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from itertools import permutations
import json
from threading import Barrier
import unittest

from tools.pet_settlement_observer import SettlementInbox, SettlementNotice
from tools.pet_settlement_report import render
from tools.pet_settlement_review import FIELD, audit, audit_inbox, source_members


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.doc, self.stream = map(json.loads, source_members())
        self.box = SettlementInbox()
        self.modes = self.doc[FIELD]["modes"]
        self.notices = [
            SettlementNotice.capture(self.box.run, b, 1, self.modes[b]["transition"])
            for b in ("independent", "mounted_only")
        ] + [SettlementNotice.capture(self.box.run, "progression", i, self.stream[i + 1])
             for i in (1, 2)]

    def test_real_repeats_are_not_duplicate_deliveries(self):
        a, b, c, d = self.notices
        self.assertEqual(b.payload, c.payload)
        self.assertEqual(c.transition()["battle_events"], d.transition()["battle_events"])
        for n in (c, d, b, a):
            self.assertEqual(self.box.receive(n), "accepted")
            self.assertEqual(self.box.receive(replace(n)), "duplicate")
        self.assertEqual(self.box.snapshot(), tuple(self.notices))
        self.assertEqual(len({n.key for n in self.box.snapshot()}), 4)
        self.assertEqual(len({k for n in self.box.snapshot() for k in n.event_keys}), 9)
        self.assertEqual(a.event_keys[-1], (self.box.run, "independent", 1, 2))
        self.assertEqual(audit_inbox(self.box, self.doc, self.stream), audit(self.doc, self.stream))

    def test_render_orders_by_origin_and_rejects_unknown_paths(self):
        records = audit(self.doc, self.stream)
        html = render(records)
        for order in permutations(records):
            self.assertEqual(render(order), html)
        with self.assertRaisesRegex(ValueError, "source pointers"):
            render((replace(records[0], key="wrong"), *records[1:]))

    def test_snapshot_is_detached_in_both_directions(self):
        n = self.notices[0]
        source = self.modes["independent"]["transition"]
        source["changes"][0]["before"]["exp"] = 75
        source["battle_events"].clear()
        self.assertEqual(self.box.receive(n), "accepted")
        read = self.box.snapshot()[0].transition()
        read["changes"][0]["after"]["level"] = 9
        read["battle_events"][-1]["damage"] = 900
        fresh = n.transition()
        self.assertEqual(fresh["changes"][0]["before"]["exp"], 0)
        self.assertEqual(fresh["changes"][0]["after"]["level"], 2)
        self.assertEqual(fresh["battle_events"][-1]["damage"], 1)
        with self.assertRaises(FrozenInstanceError):
            n.number = 2
        with self.assertRaises(ValueError):
            replace(n, payload=bytearray(n.payload))

    def test_conflict_gap_and_incomplete_observation(self):
        a, b, c, d = self.notices
        with self.assertRaisesRegex(ValueError, "preceding"):
            self.box.receive(d)
        self.assertEqual(self.box.snapshot(), ())
        self.box.receive(a)
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.box.receive(replace(a, payload=b.payload))
        self.assertEqual(self.box.snapshot(), (a,))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            audit_inbox(self.box, self.doc, self.stream)
        for n in (b, c, d):
            self.box.receive(n)
        self.stream[3]["changes"][0]["before"]["exp"] = 0
        with self.assertRaisesRegex(ValueError, "disagrees"):
            audit_inbox(self.box, self.doc, self.stream)

    def test_cancel_reload_and_late_delivery_across_runs(self):
        a, b, c, d = self.notices
        self.box.close(a.branch)
        self.box.close(a.branch)
        self.assertEqual(self.box.receive(a), "closed")
        self.assertEqual(self.box.receive(c), "accepted")
        self.box.close(c.branch)
        self.assertEqual(self.box.receive(c), "closed")
        self.assertEqual(self.box.receive(d), "closed")
        self.assertEqual(self.box.receive(b), "accepted")
        new_run = SettlementInbox()
        self.assertEqual(new_run.receive(c), "foreign_run")
        self.assertEqual(new_run.snapshot(), ())
        self.assertEqual(new_run.receive(replace(c, run=new_run.run)), "accepted")
        self.assertEqual(self.box.snapshot(), (b, c))

    def test_reject_malformed_or_inferred_events(self):
        n = self.notices[0]
        for fields in ({"branch": "unknown"}, {"number": True}, {"number": 0},
                       {"number": 2}, {"run": str(n.run)}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                replace(n, **fields)
        for fields in ({"phase": "save_reloaded"}, {"native_action_code": 0},
                       {"native_action_mapping_verified": True}, {"battle_events": []},
                       {"battle_events": [{"sequence": False}]},
                       {"battle_events": [{"sequence": 0}, {"sequence": 0}]}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                SettlementNotice.capture(*n.key, {**n.transition(), **fields})

    def test_concurrent_redelivery_is_atomic(self):
        count = 12
        barrier = Barrier(count)
        notice = self.notices[0]

        def deliver(_):
            barrier.wait(timeout=8)
            return self.box.receive(notice)

        with ThreadPoolExecutor(max_workers=count) as pool:
            results = list(pool.map(deliver, range(count)))
        self.assertEqual(results.count("accepted"), 1)
        self.assertEqual(results.count("duplicate"), count - 1)
        self.assertEqual(self.box.snapshot(), (notice,))


if __name__ == "__main__":
    unittest.main()
