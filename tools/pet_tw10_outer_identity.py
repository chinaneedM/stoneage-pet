"""Cross-check the record identity at index 1 with an isolated wrong-pointer test."""
import argparse
import json
from pathlib import Path

from pet_tw10_dispatch_layout import ACTORS, LINKS, STRIDE, SLOTS, CURRENT, CURRENT_LINK, TABLE
from pet_tw10_d_terminal import OUTER_ENTRY
from pet_tw10_d_return_trace import COMMON
from pet_tw10_native_frame_replay import STACK, Native, require, load_inputs, sha
from pet_tw10_outer_callback import N, STACK_ARG


def snapshot(m):
    return tuple(bytes(m.u.mem_read(p, n)) for p, n in
                 ((ACTORS, N), (LINKS, N), (TABLE, SLOTS*4)))


def separate_records(m, slot, amount):
    actor = ACTORS+slot*STRIDE
    link = LINKS+slot*STRIDE
    require(m.word(TABLE+4*slot) == actor and m.word(actor+12) == link
            and m.word(CURRENT+12) == CURRENT_LINK and m.word(CURRENT_LINK+0x108) == actor
            and actor != CURRENT and link != CURRENT_LINK, "active/controller identity")
    require(m.u.mem_read(CURRENT_LINK+0x54, 1) == b"\1" and m.word(CURRENT_LINK+0x58) == 0,
            "controller byte/word")
    require(m.u.mem_read(link+0x54, 1) == b"\0" and m.word(link+0x58) == amount
            and m.u.mem_read(link, 1) == b"N", "active byte/word")
    return actor


def index_one(m, pointer, expected_slots):
    require(m.reg_read("ESP") == STACK and m.word(STACK_ARG) == pointer, "index-1 input")
    before = snapshot(m)
    reads, visits, writes = [], [], []

    def observe(u, access, address, width, value, _):
        pc = m.reg_read("EIP")
        if access == m.uni.UC_MEM_WRITE:
            writes.append((pc, address, width))
        elif pc in (OUTER_ENTRY, 0x436d6b, 0x436d6e, 0x436d71):
            reads.append((pc, address, width))
        elif pc == 0x436d83:
            visits.append(address)

    handle = m.u.hook_add(m.uni.UC_HOOK_MEM_READ | m.uni.UC_HOOK_MEM_WRITE, observe)
    try:
        m.run(OUTER_ENTRY, COMMON, ["battle_outer_control"], limit=512)
    finally:
        m.u.hook_del(handle)
    link = m.word(pointer+12)
    require(reads == [(OUTER_ENTRY, STACK_ARG, 4), (0x436d6b, pointer+12, 4),
                      (0x436d6e, link+0x54, 1), (0x436d71, link+0x58, 4)], "index-1 record reads")
    require(visits == [TABLE+4*i for i in range(expected_slots)] and not writes and
            snapshot(m) == before and m.reg_read("ESP") == STACK, "index-1 state or scan")
    return dict(argument=pointer, linked_record=link, scan=len(visits), writes=len(writes),
                byte=m.u.mem_read(link+0x54, 1)[0], word=m.word(link+0x58), stop=m.reg_read("EIP"))


class NegativeControl:
    """Never alter the actual D frame to obtain a counterexample."""
    def __init__(self, exe):
        self.m = Native(exe, {})
        for p, n in ((ACTORS, N), (LINKS, N), (TABLE, SLOTS*4)):
            self.m.map(p, n)

    def run(self, image, row):
        m = self.m
        for p, buf in zip((ACTORS, LINKS, TABLE), image, strict=True):
            m.u.mem_write(p, buf)
        actor = separate_records(m, row["actor_index"], row["amount"])
        m.reg_write("ESP", STACK)
        m.reg_write("EFLAGS", 2)
        m.put(STACK_ARG, actor)
        return index_one(m, actor, row["actor_index"] + 1 if row["amount"] == 0 else 0)


def validate_pairs(cases):
    keys = {(r['warm'], r['amount'], r['slot']) for r in cases}
    require(len(cases) == len(keys) == 120 and
            keys == {(w, a, i) for w in (False, True) for a in (0, 1, 16) for i in range(SLOTS)},
            "joined controller coverage")
    for r in cases:
        normal, wrong = r['controller'], r['negative']
        require((normal["argument"], normal["linked_record"], normal["byte"], normal["word"]) ==
                (CURRENT, CURRENT_LINK, 1, 0), "controller input")
        require((wrong["argument"], wrong["linked_record"], wrong["byte"], wrong["word"]) ==
                (ACTORS+r["slot"]*STRIDE, LINKS+r["slot"]*STRIDE, 0, r["amount"]), "actor input")
        require(normal["scan"] == 0 and wrong["scan"] == (r["slot"]+1 if r["amount"] == 0 else 0)
                and normal["stop"] == wrong["stop"] == COMMON
                and normal["writes"] == wrong["writes"] == 0, "wrong-pointer differential")


def compare_baseline(archive, rows, name):
    payload = json.loads(archive.read("pet-tw10-" + name + ".json"))
    index = lambda r: (r["warm"], r["amount"], r.get("slot", r.get("actor_index")))
    require(len(rows) == len(payload["cases"]) == 120 and
            sorted(rows, key=index) == sorted(payload["cases"], key=index),
            "earlier evidence changed " + name)


def joined_replay(data):
    import zipfile
    from pet_tw10_d_frame_join import replay as join
    from pet_tw10_d_frame_audit import FrameAudit
    from pet_tw10_d_return_trace import ReturnTrace
    from pet_tw10_d_terminal import TerminalAudit
    from pet_tw10_outer_callback import (ENTRY, LOAD, AFTER, ENTRY_SP, start_frame,
                                         finish_prefix, check_slot)
    from pet_tw10_outer_dispatch_audit import DISPATCH
    from pet_tw10_outer_table import helper_source, SelectorFixture, run_helper, GLOBAL
    from pet_tw10_native_frame_replay import HALT, OBJ

    exe = data["source/sa_3.exe"]
    source = SelectorFixture(data)
    graph, slots = helper_source(exe)
    negative = NegativeControl(exe)
    trace = ReturnTrace(exe)
    terminal = TerminalAudit(trace, exe)
    results = []

    class JoinedFrame(FrameAudit):
        def prepare(self, m, slot, graphic, records, ticks, meta):
            # Explicit state-0 dispatch. Do not pretend that a newly
            # registered controller (linked byte 3) starts in this state.
            self.mode = 0
            m.put(CURRENT+8, ENTRY)
            m.put(CURRENT+0x84, self.mode)
            super().prepare(m, slot, graphic, records, ticks, meta)
            return self.prefix

        def prefix(self, m):
            slot = self.pending[0]
            source.install(m, (slot+3) % 8)
            self.reads = []
            self.writes = []

            def watch(u, access, address, width, value, _):
                pc = m.reg_read("EIP")
                if access == m.uni.UC_MEM_WRITE:
                    if address < STACK_ARG+4 and address+width > ENTRY_SP:
                        self.writes.append((pc, address, width))
                elif pc in (LOAD, AFTER, OUTER_ENTRY):
                    self.reads.append((pc, address, width))

            self.handle = m.u.hook_add(m.uni.UC_HOOK_MEM_READ | m.uni.UC_HOOK_MEM_WRITE, watch)
            start_frame(m, CURRENT)
            self.helper = run_helper(m, graph, slots, source, CURRENT)
            require(self.helper["reason"] == "returned", "no helper return " + str(self.helper["reason"]))
            require(len(self.helper["calls"]) == 1 and self.helper["calls"][0]["object"] == OBJ and
                    self.helper["calls"][0]["call"] == 0x43613e and OBJ not in (CURRENT, ACTORS+slot*STRIDE),
                    "auxiliary selector identity")
            require(finish_prefix(m, CURRENT) == DISPATCH, "no initial reader path")
            check_slot(CURRENT, *self.reads)

        def check_return(self, m, row):
            try:
                super().check_return(m, row)
                require(m.reg_read("EIP") == OUTER_ENTRY and m.word(STACK_ARG) == CURRENT
                        and m.word(ENTRY_SP) == HALT and m.word(GLOBAL) == OBJ,
                        "caller slot did not survive D")
                separate_records(m, row["actor_index"], row["amount"])
                image = snapshot(m)
                original = index_one(m, CURRENT, 0)
                require(not self.writes and self.reads == [(LOAD, STACK_ARG, 4),
                        (AFTER, CURRENT+12, 4), (OUTER_ENTRY, STACK_ARG, 4)], "argument read/write drift")
            finally:
                m.u.hook_del(self.handle)
            wrong = negative.run(image, row)
            results.append(dict(warm=row["warm"], amount=row["amount"], slot=row["actor_index"],
                                mode=self.mode, helper_calls=len(self.helper["calls"]),
                                argument_reads=self.reads, controller=original, negative=wrong))

    frames = []
    for warm in (False, True):
        group = JoinedFrame(warm, terminal)
        frames.extend(join(data, audit=group))
        require(group.pending is None, "incomplete frame")
    archive = Path(__file__).resolve().parents[1] / "evidence/source-screen/tw10-d-audit-r1.zip"
    require(sha(archive.read_bytes()) ==
            "ce65ce8f94e464660b5b09f41a227aa6493a771135f6cf4b13a74e909d676035", "D baseline")
    with zipfile.ZipFile(archive) as z:
        compare_baseline(z, frames, "d-audit-first")
        compare_baseline(z, trace.cases, "d-return-first")
        compare_baseline(z, terminal.cases, "d-terminal-first")
    validate_pairs(results)
    return dict(schema="stoneage.pet.tw10.outer-identity.r1", exe_sha256=sha(exe),
                cases=results, matched_archived_sets=3, controller_argument_supplied=True,
                auxiliary_input_supplied=True, controlled_initial_cursor=True, synthetic_heap_returns=True,
                controlled_state_zero=True, original_caller_registration_executed=False,
                original_packet_schema_verified=False, wall_clock_verified=False,
                full_client_executed=False, npc_locked=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-dir", type=Path, required=True)
    p.add_argument("--write", type=Path, required=True)
    a = p.parse_args()
    a.archive = None
    result = joined_replay(load_inputs(a))
    a.write.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    rows = result["cases"]
    print("TW10_CONTROLLER_JOIN", len(rows),
          sum(r["negative"]["scan"] != r["controller"]["scan"] for r in rows),
          sum(r["negative"]["scan"] for r in rows))
