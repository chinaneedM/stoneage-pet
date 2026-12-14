"""Differential test of the existing controlled #786 lifecycle, using the same inputs twice.

The test harness intercepts calls to count them and observe exact before/after
values. It never replaces a result. Only derived counts, IDs and reviewed
public evidence leave this process. Run in the pinned shared checkout.
"""
from argparse import ArgumentParser
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import inspect
import json
from pathlib import Path
import subprocess
from unittest.mock import patch

from tools.pet_settlement_observer import SettlementInbox, SettlementNotice
from tools.pet_settlement_review import audit_inbox, canonical, require, source_members


def balances(state):
    return (tuple(sorted(state.hp_by_participant_id.items())),
            tuple(sorted(state.pending_exp_by_participant_id.items())))


class Probe:
    """Redelivery tests at the publication point, before another engine call."""

    def __init__(self):
        self.inbox = SettlementInbox()
        self.run = self.inbox.run
        self.cancelled = SettlementInbox(self.run)
        self.foreign = SettlementInbox()
        self.calls = []
        self.closed = []
        self.checks = Counter()
        self.current = None

    def check(self, box, notice, expected):
        require(box.receive(notice) == expected, "unexpected notification result: " + expected)
        self.checks[expected] += 1

    def receive(self, notice):
        require(self.calls[-1][0] == "settle", "notification not adjacent to settlement")
        before = self.current()
        count = len(self.calls)
        self.check(self.inbox, notice, "accepted")
        copy = SettlementNotice.capture(*notice.key, notice.transition())
        self.check(self.inbox, copy, "duplicate")
        self.cancelled.close(notice.branch)
        self.check(self.cancelled, notice, "closed")
        self.check(self.foreign, notice, "foreign_run")
        value = copy.transition()
        value["battle_events"].clear()
        value["changes"][0]["after"]["exp"] = -1
        require(self.current() == before and len(self.calls) == count, "callback changed live state")
        self.checks["adjacent_unchanged"] += 1

    def close(self, branch):
        expected = "grown" if branch == "progression" else "participation-" + branch
        require(self.calls[-1][:2] == ("reload", expected), "branch closed without matching reload")
        prior, count = self.current(), len(self.calls)
        self.inbox.close(branch)
        self.closed.append(branch)
        for n in self.inbox.snapshot():
            if n.branch == branch:
                self.check(self.inbox, n, "closed")
        require(self.current() == prior and len(self.calls) == count, "late delivery changed reloaded state")
        self.checks["reload_unchanged"] += 1

    def summary(self, report, stream):
        records = audit_inbox(self.inbox, report, stream)
        notices = self.inbox.snapshot()
        require(self.closed == ["independent", "mounted_only", "progression"], "missing close")
        require(not self.foreign.snapshot() and not self.cancelled.snapshot(), "stale delivery admitted")
        require(self.checks == dict(accepted=4, duplicate=4, closed=8, foreign_run=4,
                                    adjacent_unchanged=4, reload_unchanged=3), "delivery totals")
        require(len({k for n in notices for k in n.event_keys}) == 9, "event identity collision")
        return dict(run_id=self.run.hex, checks=dict(self.checks),
                    settlements=[dict(branch=n.branch, ordinal=n.number, source=row.key,
                                      event_sequences=[k[-1] for k in n.event_keys],
                                      payload_sha256=sha256(n.payload).hexdigest())
                                 for n, row in zip(notices, records, strict=True)])


def measure(module, archive, exe, *, enabled):
    """Compare serialized states, round ledgers and actual save writes in memory only."""
    from tools.stoneage_local_runtime_core import encode_local_runtime_session as encode

    probe = Probe()
    cls = module.LocalRuntimeSessionCoordinator
    store = module.LocalFilesystemPersistenceStore
    original_settle = cls.settle_persistent_group_battle_with_recovered25_exp
    original_resolve = cls.resolve_persistent_attack_wait_round
    original_reload = cls.continue_game
    original_save = store.save

    def files(coordinator):
        # Temporary directory belongs solely to this test. No file data is exported.
        root = coordinator.persistence.root
        return tuple((p.name, p.read_bytes()) for p in sorted(root.iterdir()) if p.is_file())

    def resolve(coordinator, *args, **kwargs):
        ctx, result = original_resolve(coordinator, *args, **kwargs)
        probe.calls.append(("resolve", balances(result.after)))
        return ctx, result

    def settle(coordinator, ctx, **kwargs):
        session = original_settle(coordinator, ctx, **kwargs)
        state = ctx.persistent_battle_state
        probe.calls.append(("settle", encode(session), balances(state)))
        probe.current = lambda: (encode(session), balances(state), files(coordinator))
        return session

    def save(instance, key, payload):
        result = original_save(instance, key, payload)
        require(instance.load(key) == payload, "save readback mismatch")
        probe.calls.append(("write", key, payload))
        return result

    def reload(coordinator, key):
        session = original_reload(coordinator, key)
        probe.calls.append(("reload", key, encode(session)))
        probe.current = lambda: (encode(session), files(coordinator))
        return session

    stream = []
    with ExitStack() as stack:
        for obj, method, watched in (
                (cls, "resolve_persistent_attack_wait_round", resolve),
                (cls, "settle_persistent_group_battle_with_recovered25_exp", settle),
                (cls, "continue_game", reload), (store, "save", save)):
            stack.enter_context(patch.object(obj, method, watched))
        report = module.run(archive, exe, completion_stage=True, independent_pet_stage=True,
                            observe=stream.append, settlement_observer=probe if enabled else None)
    probe.current = None
    require((canonical(report), canonical(stream)) == source_members(),
            "lifecycle or seven-phase stream differs from #786")
    return probe, report, stream


def verify(archive, exe, expected_commit):
    from tools import pet_recovered25_source_lifecycle as lifecycle

    shared = Path.cwd().resolve()
    require(Path(inspect.getfile(lifecycle.LocalRuntimeSessionCoordinator)).resolve().parents[1] == shared,
            "unexpected coordinator checkout")
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() == expected_commit,
            "unexpected shared revision")
    with patch.object(lifecycle, "SHARED", shared):
        control, _, _ = measure(lifecycle, archive, exe, enabled=False)
        actual, report, stream = measure(lifecycle, archive, exe, enabled=True)
    require(actual.calls == control.calls, "observer changed engine sequence, balances, session or saves")
    counts = Counter(row[0] for row in actual.calls)
    require(counts["resolve"] == counts["settle"] >= 4 and counts["write"] >= 4
            and counts["reload"] >= 4, "incomplete engine observation")
    data = actual.summary(report, stream)
    data.update(schema="stoneage.pet.delivery-audit.r1", shared_commit=expected_commit,
                control_and_observed_calls_each=dict(counts), exact_call_values_equal=True,
                exact_archived_members_equal=True, legacy_phases=len(stream),
                original_game_executed=False, native_action_code=None, native_action_mapping_verified=False)
    return data, report, stream


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--shared-commit", required=True)
    parser.add_argument("--audit", type=Path, required=True)
    args = parser.parse_args()
    data, report, stream = verify(args.archive, args.exe, args.shared_commit)
    args.audit.write_bytes(canonical(data))
    print(json.dumps({"lifecycle": report, "presentation_events": stream}, sort_keys=True))
