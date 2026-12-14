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

from tools.pet_settlement_observer import POST_REBIRTH, SettlementInbox, SettlementNotice
from tools.pet_settlement_review import audit_primary_notices, canonical, require, source_members


def balances(state):
    return (tuple(sorted(state.hp_by_participant_id.items())),
            tuple(sorted(state.pending_exp_by_participant_id.items())))


RELOAD_KEYS = {
    "independent": "participation-independent", "mounted_only": "participation-mounted_only",
    "progression": "grown", "rebirth": "rebirth-grown", "completion": "source-helper-complete-grown",
}


def audit_post_rebirth(notices, report):
    """Use each actual growth record as its own reference, even across identical XP traces."""
    require(tuple((n.branch, n.number) for n in notices) == tuple(POST_REBIRTH), "post-rebirth IDs")
    prior = {}
    result = []
    for n in notices:
        lifecycle = report if n.branch == "rebirth" else report["completion_reward_progression"]
        branch = lifecycle["post_rebirth_growth"]
        expected = branch["battles"][n.number - 1]
        t = n.transition()
        require(branch["same_saved_identity"] and branch["earlier_save_unchanged"]
                and branch["save_reload_verified"] and branch["rebirth_count"] == 1,
                "rebirth scope")
        require(len(t["changes"]) == 1 and t["changes"][0]["kind"] == "slot_changed"
                and t["changes"][0]["slot"] == 0, "reborn owner slot")
        change, = t["changes"]
        a, b, g = change["before"], change["after"], t["growth"]
        for pet in (a, b):
            require((pet["template_id"], pet["variant_id"]) ==
                    (branch["target_template"], branch["target_variant"]), "target changed")
        if n.number == 1:
            require((a["level"], a["exp"], a["max_exp"], g["ai_before"]) ==
                    (1, 0, 2, branch["variable_ai_before"]), "rebirth starting point")
        else:
            require((a, g["ai_before"]) == prior[n.branch]
                    and g["ai_after"] == branch["variable_ai_after"], "post-rebirth chain")
        prior[n.branch] = (b, g["ai_after"])
        require((g["rank"], g["allocation"]) == (branch["new_rank"], branch["new_alloc_point"]),
                "rebirth allocation changed")
        require(g["increments"] == [v * expected["levels_gained"] for v in branch["growth_increment"]],
                "growth increments disagree with the branch")
        require((b["level"], b["exp"], b["max_exp"], b["level"]-a["level"]) ==
                (expected["level"], expected["exp"], expected["next_exp"], expected["levels_gained"])
                and a["exp"] + expected["award"] == b["exp"] + expected["levels_gained"]*a["max_exp"],
                "post-rebirth EXP")
        hits = [e for e in t["battle_events"] if e["command1"] == 1]
        require(len(hits) == 1 and not any(e["participant_id"] == "pet:0" for e in t["battle_events"]),
                "mounted reward is not an independent action")
        hit, = hits
        require((hit["participant_id"], hit["battle_slot"], hit["resolved_target_slot"],
                 hit["target_hp_before"], hit["target_hp_after"]) == ("player", 0, 10, 1, 0),
                "mounted hit mismatch")
        result.append(dict(branch=n.branch, ordinal=n.number, source_summary=POST_REBIRTH[n.branch, n.number],
                           event_sequences=[k[-1] for k in n.event_keys],
                           payload_sha256=sha256(n.payload).hexdigest(), transition=t))
    return result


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
        expected = RELOAD_KEYS[branch]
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
        notices = self.inbox.snapshot()
        require(self.closed == list(RELOAD_KEYS), "missing close")
        require(len(notices) == sum(row[0] == "settle" for row in self.calls) == 8,
                "unobserved or extra EXP settlement")
        records = audit_primary_notices(notices[:4], report, stream)
        post = audit_post_rebirth(notices[4:], report)
        require(not self.foreign.snapshot() and not self.cancelled.snapshot(), "stale delivery admitted")
        require(self.checks == dict(accepted=8, duplicate=8, closed=16, foreign_run=8,
                                    adjacent_unchanged=8, reload_unchanged=5), "delivery totals")
        require(len({k for n in notices for k in n.event_keys}) ==
                sum(len(n.event_keys) for n in notices), "event identity collision")
        return dict(run_id=self.run.hex, checks=dict(self.checks), post_rebirth=post,
                    settlements=[dict(branch=n.branch, ordinal=n.number, source=row.key,
                                      event_sequences=[k[-1] for k in n.event_keys],
                                      payload_sha256=sha256(n.payload).hexdigest())
                                 for n, row in zip(notices[:4], records, strict=True)])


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
    data.update(schema="stoneage.pet.delivery-audit.r2", shared_commit=expected_commit,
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
