"""TW10 D first-frame differential with pre-reader fixtures and a no-D control.

The replay uses the existing D path, including its original parser and both
effects. Only numeric receipts leave the runner. No rendered assets or audio.
"""
import argparse
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import (
    OBJ, STACK, load_inputs, pair, reference_call, require, sha,
)
from pet_tw10_dispatch_layout import ACTORS, LINKS, STRIDE, TABLE, SLOTS

R1_SHA = "f2e63b657638992a13dcdffef8da9f9a58201fcf823a8cf0b7deccf5d0f70ea2"
AMOUNTS = (0, 1, 16)
SPEED = 7  # Fixture to make the uninterrupted next call distinguishable.
ANIMATION = (0x80, *range(0x124, 0x150, 4))


def read(m, start, size):
    return bytes(m.u.mem_read(start, size))


def animation(m, actor):
    return {off: m.word(actor + off) for off in ANIMATION}


def check_actors(before, after, slot, value, *, selected=False):
    """Prohibit any other change to the 20 actors and control object."""
    require(len(before) == len(after) == (SLOTS + 1) * STRIDE and 0 <= slot < SLOTS,
            "actor array shape")
    expected = bytearray(before)
    base = slot * STRIDE
    struct.pack_into("<i", expected, base + 0x64, value)
    if selected:
        # Selector outputs checked against the independent reference at the
        # call site. Keep graphic and direction in this byte-for-byte guard.
        for off in ANIMATION:
            if off not in (0x124, 0x134):
                p = base + off
                expected[p:p+4] = after[p:p+4]
    if expected != after:
        i = next(i for i, (a, b) in enumerate(zip(expected, after)) if a != b)
        raise ValueError(f"actor changed at slot {i // STRIDE} offset {i % STRIDE:#x}")


def check_matrix(rows, baseline):
    """Check identities, not just list lengths or totals per command."""
    seen = set()
    for row in rows:
        amount, slot = row["amount"], row["actor_index"]
        require(type(amount) is int and type(slot) is int and amount in AMOUNTS and
                0 <= slot < SLOTS and (amount, slot) not in seen, "D case identity")
        seen.add((amount, slot))
        require(row["variant"] == f"d_0_0_{amount}" and
                row["actor"] == ACTORS + slot * STRIDE and
                row["direction"] == slot % 8 and row["graphic"] == 100297 and
                row["action"] == 1, "D case join")
        require((row["value_before_clamp"], row["value_after_clamp"], row["counter"]) ==
                {0: (1, 1, 5), 1: (0, 0, 6), 16: (-15, 0, 6)}[amount], "D boundary outcome")
        # Every outcome including exact zero must select the same first frame
        # as the accepted R1 case for this actor. R1 contains no zero case.
        require(type(row["warm"]) is bool and
                (row["prior_index"], row["prior_countdown"], row["no_d_countdown"]) ==
                ((1, SPEED - 1, SPEED - 2) if row["warm"] else (0, 0, None)),
                "D interrupted-action fixture")
        reference = baseline[(0 if amount == 1 else amount, slot)]
        for key, value in reference.items():
            if amount == 1 and key in ("variant", "value_before_clamp", "value_after_clamp", "counter"):
                continue
            require(row[key] == value, "D R1 differential " + key)
    require(seen == {(n, i) for n in AMOUNTS for i in range(SLOTS)}, "D matrix missing cases")


class FrameAudit:
    def __init__(self, warm, after_return=None):
        self.after_return = after_return
        self.warm = warm
        self.pending = None

    def prepare(self, m, slot, graphic, records, ticks, meta):
        require(self.pending is None, "previous case not consumed")
        actor, direction = ACTORS + slot * STRIDE, slot % 8
        self.pending = (slot, actor)
        # Distinct coordinates expose copying offsets from the wrong slot.
        x, y = 100 + 7 * slot, 120 + slot
        for off, val in ((24, x), (28, y), (0x80, 7777), (0x124, graphic),
                         (0x134, direction)):
            m.put(actor + off, val)
        self.control = None
        if self.warm:
            # One original selector call on the real fixture actor. A copy of
            # the resulting actor takes the no-command path, never the D path.
            m.put(actor + 0x12c, 1)
            i = pair(records, direction, 1)
            rec = records[i]
            require((rec["direction"], rec["action"]) == (direction, 1), "warm source pair")
            old = dict(bitmap=7777, index=0, countdown=0, marker=0, x=0, y=0)
            expected = reference_call(old, rec["frames"], ticks[i], meta, SPEED, 0)
            for event in expected["sound"]:
                event[1:3] = [x, y]
            context = m.u.context_save()
            scratch = read(m, OBJ, STRIDE)
            try:
                initial = m.selector_call(SPEED, 0, actor=actor, stack=STACK-0x2000)
                require(initial == expected and initial["countdown"] == SPEED - 1 and
                        initial["index"] == 1 and m.word(actor + 0x130) == 1,
                        "prior source action " + str((slot, initial, m.word(actor + 0x130))))
                prior = read(m, actor, STRIDE)
                m.u.mem_write(OBJ, prior)
                control = m.selector_call(0, 0, stack=STACK-0x2000)
                require(control == reference_call(initial, rec["frames"], ticks[i], meta, 0, 0)
                        and control["countdown"] == SPEED - 2 and not control["helper"]
                        and read(m, actor, STRIDE) == prior, "uninterrupted selector control")
                self.control = control["countdown"]
            finally:
                m.u.mem_write(OBJ, scratch)
                m.u.context_restore(context)
        self.before = read(m, ACTORS, (SLOTS + 1) * STRIDE)
        self.table = read(m, TABLE, SLOTS * 4)
        self.fields = animation(m, actor)

    def check_numeric(self, m, row, counter):
        slot, actor = self.pending
        require((row["actor_index"], row["source_actor"]) == (slot, actor)
                and m.word(TABLE + 4 * slot) == actor and m.word(actor + 12) == LINKS + slot * STRIDE,
                "selected slot identity")
        self.amount = int(row["variant"].split("_")[-1])
        require(self.amount in AMOUNTS and m.word(counter) == 5, "D numeric fixture")
        check_actors(self.before, read(m, ACTORS, len(self.before)), slot, 1 - self.amount)
        self.links = read(m, LINKS, (SLOTS + 1) * STRIDE)

    def guard_effects(self, m, addresses):
        require(len(set(addresses)) == 7, "distinct list and effect objects")
        self.effects = {p: read(m, p, STRIDE) for p in addresses}

    def check_entry(self, m, actor, selector):
        require(m.reg_read("EIP") == selector and m.reg_read("ESI") == actor == self.pending[1],
                "D selector entry identity")
        require(animation(m, actor) == {**self.fields, 0x12c: 1, 0x130: 0xffffffff},
                "D changed animation outside action/reset before selector")

    def check_return(self, m, row):
        slot, actor = self.pending
        require(m.reg_read("EIP") == row["original_selector_return"] and
                m.reg_read("ESI") == actor and read(m, TABLE, len(self.table)) == self.table,
                "D return identity")
        check_actors(self.before, read(m, ACTORS, len(self.before)), slot,
                     max(0, 1 - self.amount), selected=True)
        require(read(m, LINKS, len(self.links)) == self.links, "D links changed after numeric update")
        require(all(read(m, p, STRIDE) == original for p, original in self.effects.items()),
                "D effects changed during selector")
        first = row["first_frame"]
        require(first["index"] == 1 and first["helper"] and m.word(actor + 0x12c) == 1
                and m.word(actor + 0x130) == 1 and first["countdown"] != self.control,
                "D did not restart the selected source action")
        row.update(amount=self.amount, warm=self.warm, prior_index=self.fields[0x13c],
                   prior_countdown=self.fields[0x140], no_d_countdown=self.control,
                   position=[m.signed(actor + 24), m.signed(actor + 28)])
        self.pending = None
        if self.after_return is not None:
            self.after_return(m, row)


def replay(data, baseline_bytes, *, after_return=None):
    require(sha(baseline_bytes) == R1_SHA, "R1 receipt changed")
    from pet_tw10_d_frame_join import replay as join
    accepted = json.loads(baseline_bytes)
    require(accepted["exe_sha256"] == sha(data["source/sa_3.exe"]), "R1 executable identity")
    baseline = {(int(r["variant"].split("_")[-1]), r["actor_index"]): r
                for r in accepted["cases"]}
    require(len(accepted["cases"]) == 40 and
            set(baseline) == {(n, i) for n in (0, 16) for i in range(SLOTS)}, "R1 coverage")
    cases = []
    for warm in (False, True):
        audit = FrameAudit(warm, after_return)
        rows = join(data, audit=audit)
        require(audit.pending is None and all(r["warm"] is warm for r in rows), "D audit scope")
        check_matrix(rows, baseline)
        cases.extend(rows)
    return dict(schema="stoneage.pet.tw10.d-frame-audit.r1", exe_sha256=accepted["exe_sha256"],
                baseline_sha256=R1_SHA, cases=cases, prior_speed_fixture=SPEED,
                controlled_actor_graphic_direction_position=True, controlled_crt_returns=True,
                synthetic_commands_and_list=True, real_packet_schema_verified=False,
                native_wall_clock_verified=False, actual_audio_output=False,
                rendered_pixels_verified=False, full_client_executed=False, npc_locked=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive", type=Path)
    g.add_argument("--source-dir", type=Path)
    p.add_argument("--baseline", type=Path, required=True)
    p.add_argument("--write", type=Path, required=True)
    p.add_argument("--return-report", type=Path)
    p.add_argument("--terminal-report", type=Path)
    args = p.parse_args()
    if args.terminal_report and not args.return_report:
        p.error("--terminal-report also requires --return-report")
    data = load_inputs(args)
    trace = None
    if args.return_report:
        from pet_tw10_d_return_trace import ReturnTrace
        trace = ReturnTrace(data["source/sa_3.exe"])
    terminal = None
    if args.terminal_report:
        from pet_tw10_d_terminal import TerminalAudit
        terminal = TerminalAudit(trace, data["source/sa_3.exe"])
    result = replay(data, args.baseline.read_bytes(), after_return=terminal or trace)
    encoded = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    args.write.write_bytes(encoded)
    if trace is not None:
        trace.write(args.return_report, sha(encoded))
    if terminal is not None:
        terminal.write(args.terminal_report, data["source/sa_3.exe"], sha(args.return_report.read_bytes()))
    for warm in (False, True):
        for amount in AMOUNTS:
            group = [r for r in result["cases"] if r["warm"] == warm and r["amount"] == amount]
            sample = group[0]
            print("TW10_D_AUDIT", warm, amount, len(group), sample["value_before_clamp"],
                  sample["value_after_clamp"], sample["counter"], sample["prior_countdown"],
                  sample["no_d_countdown"], sample["first_frame"]["countdown"])
