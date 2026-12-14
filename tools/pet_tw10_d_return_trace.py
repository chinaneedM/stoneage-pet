"""Follow a completed D selector's actual direct successors, without resuming a caller.

No register, actor or return address is synthesized here. Collect derived
state only. The shared processing entry and unverified callees are stops.
"""
from collections import Counter
import json

from pet_tw10_dispatch_layout import ACTORS, LINKS, TABLE, SLOTS, STRIDE
from pet_tw10_native_frame_replay import BASE, STACK, require, sha

START = 0x436754
COMMON = 0x436ee9
AUDIT_SHA = "6f663621f255d54564030c105eca87fca30e72fc387d3071eb3aca1146b0da45"
BUDGET = 128


def state_ranges(cursor, counter):
    # Only data established by the receiver, dispatch or validated D path.
    return ((ACTORS, (SLOTS + 1) * STRIDE), (LINKS, (SLOTS + 1) * STRIDE),
            (TABLE, SLOTS * 4), (STACK - 12, 12), (STACK + 16, 12),
            (cursor, 4), (counter, 4))


def admitted(address, size, ranges):
    return size > 0 and any(lo <= address and address + size <= lo + count
                            for lo, count in ranges)


def validate_path(nodes, steps, stop, *, start=START):
    require(0 < len(steps) <= BUDGET and steps[0] == start, "missing D return")
    for pc, target in zip(steps, steps[1:] + [stop]):
        require(pc in nodes and nodes[pc][2] is None and target in nodes[pc][1],
                "invalid D successor or crossed frontier")
    require(stop not in nodes or nodes[stop][2] is not None, "premature D stop")


def follow(m, nodes, ranges, start):
    steps, accesses = [], []
    previous = m.allowed, m.stop

    def observe(u, access, address, size, value, _):
        pc = m.reg_read("EIP")
        require(admitted(address, size, ranges),
                f"undeclared D continuation data {pc:#x} {address:#x} size={size}")
        accesses.append([pc, "write" if access == m.uni.UC_MEM_WRITE else "read", address, size])

    hook = m.u.hook_add(m.uni.UC_HOOK_MEM_READ | m.uni.UC_HOOK_MEM_WRITE, observe)
    try:
        m.allowed, m.stop = {"battle_d_return"}, None
        while True:
            pc = m.reg_read("EIP")
            if pc not in nodes or nodes[pc][2] is not None:
                break
            require(len(steps) < BUDGET, "D return budget")
            steps.append(pc)
            m.u.emu_start(pc, 0, count=1)
            require(m.reg_read("EIP") in nodes[pc][1], f"D return successor at {pc:#x}")
    finally:
        m.u.hook_del(hook)
        m.allowed, m.stop = previous
    validate_path(nodes, steps, pc, start=start)
    return steps, accesses, pc


class ReturnTrace:
    def __init__(self, exe):
        from pet_tw10_battle_object_trace import walk, describe
        from pet_tw10_d_selector_entry import SELECTOR_CALL, SELECTOR, COUNTER
        from pet_tw10_reader_dispatch_join import CURSOR

        call = walk(exe, BASE, [SELECTOR_CALL], low=SELECTOR_CALL, high=START, budget=1)
        require(call[SELECTOR_CALL][1] == (START,) and call[SELECTOR_CALL][3] == SELECTOR,
                "D selector successor changed")
        self.nodes = walk(exe, BASE, [START], low=START, high=COMMON, budget=1024)
        self.digest = sha(exe)
        self.cursor = CURSOR
        self.counter = COUNTER
        self.ranges = state_ranges(CURSOR, COUNTER)
        self.describe = describe
        self.cases = []

    def __call__(self, m, row):
        actor = row["actor"]
        require(m.reg_read("EIP") == row["original_selector_return"] == START and
                m.reg_read("ESI") == actor and m.reg_read("ESP") == STACK - 12,
                "D selector return continuity")
        cursor = m.word(self.cursor)
        prior = bytes(m.u.mem_read(ACTORS, (SLOTS + 1) * STRIDE))
        prior_links = bytes(m.u.mem_read(LINKS, (SLOTS + 1) * STRIDE))
        steps, accesses, pc = follow(m, self.nodes, self.ranges, START)
        if pc in self.nodes:
            _, _, reason, callee = self.nodes[pc]
        else:
            reason = "common_processing_entry" if pc == COMMON else "outside_direct_window"
            callee = None
        require(m.word(actor + 12) == LINKS + row["actor_index"] * STRIDE and
                m.word(TABLE + row["actor_index"] * 4) == actor, "lost D actor")
        after = bytes(m.u.mem_read(ACTORS, len(prior)))
        after_links = bytes(m.u.mem_read(LINKS, len(prior_links)))
        self.cases.append(dict(warm=row["warm"], amount=row["amount"], slot=row["actor_index"],
            steps=steps, stop=pc, reason=reason, unexecuted_callee=callee, data_access=accesses,
            esp_delta=m.reg_read("ESP")-STACK, cursor_before=cursor, cursor_after=m.word(self.cursor),
            counter_before=row["counter"], counter_after=m.word(self.counter),
            actor_changed_bytes=[i for i, (a, b) in enumerate(zip(prior, after)) if a != b],
            link_changed_bytes=[i for i, (a, b) in enumerate(zip(prior_links, after_links)) if a != b]))

    def write(self, path, digest):
        require(digest == AUDIT_SHA, "prior 120-case audit changed")
        require(len(self.cases) == 120 and {(r["warm"], r["amount"], r["slot"]) for r in self.cases}
                == {(w, a, s) for w in (False, True) for a in (0, 1, 16) for s in range(20)},
                "D continuation coverage")
        used = {pc for r in self.cases for pc in r["steps"] + [r["stop"]] if pc in self.nodes}
        graph = [dict(**self.describe(self.nodes[pc][0]), successors=list(self.nodes[pc][1]),
                      frontier=self.nodes[pc][2], callee=self.nodes[pc][3]) for pc in sorted(used)]
        report = dict(schema="stoneage.pet.tw10.d-return-trace.r1", exe_sha256=self.digest,
                      audit_sha256=digest, cases=self.cases, visited_graph=graph,
                      further_callees_executed=False, native_wall_clock_verified=False,
                      original_packet_schema_verified=False, full_client_executed=False,
                      controlled_actor_and_stream=True, npc_locked=True)
        path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        counts = Counter((r["reason"], hex(r["stop"]), r["esp_delta"]) for r in self.cases)
        print("TW10_D_RETURN", len(self.cases), sorted(counts.items()))
