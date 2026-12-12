"""Read-only test of the archived R6 -> R9 handoff in the existing CPU fixture.

No emulator state is transferred between separate runs. Every continuation
keeps the actual stack and player array that reached the R6 stop. The only
added inputs are explicit empty-slot fixtures, never a default for a save.
"""
import hashlib
import json
import struct
from pathlib import Path

BASE = Path("evidence/source-screen")
R6 = "2ef53ef90f67522bf4b5d8ad26e5f8b043360b9ecc846661861a4d712afbe214"
R9 = "14c0c218cc36881a2d4ca7a6e762f408733cee5a50e60a55221456070ad17254"
SELECTORS = (0, 4, -1)
ROOT = "CHAR_complianceParameter"
STATUS = "CHAR_send_P_StatusString"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def prior(name, expected):
    raw = (BASE / ("recovered25-native-" + name + ".json")).read_bytes()
    assert digest(raw) == expected
    return json.loads(raw)


def only_call(calls, name):
    call, = [v for v in calls if v["names"] == [name]]
    return call


def word(mem, offset):
    return struct.unpack_from("<i", mem, offset)[0]


def write_word(mem, offset, value):
    struct.pack_into("<I", mem, offset, value & 0xffffffff)


class Handoff:
    def __init__(self, r6, r9, image_base, image_size):
        self.expected = {v["key"]: v for v in r6["cases"] if not v["returned"]}
        assert len(self.expected) == 18
        self.contracts = r9["contracts"]
        self.control, = [c for c in r9["cases"] if c["actor"] == 7 and c["variant"] == "baseline"]
        self.allowed_writes = {(w["pc"], w["offset"]) for w in self.control["writes"]}
        minus, = [v for v in r9["field87_controls"] if v["actor"] == 7
                  and v["variant"] == "baseline" and v["only_input_delta"]["to"] == -1]
        self.allowed_writes.update((w["pc"], w["offset"]) for w in minus["writes_after_r6"])
        self.global_writes = self.control["global_writes"]
        calls = [w["call"] for w in r6["exp_function"]["call_windows"]]
        self.root_call = only_call(calls, ROOT)
        self.status = next(c for c in calls if c["site"] > self.root_call["site"])
        assert self.status["names"] == [STATUS]
        assert self.root_call["target"] == self.contracts[ROOT]["start"]
        self.base, self.size = image_base, image_size
        self.rows, self.reference_inputs, self.traces = [], {}, {}
        self.cpu = None

    def prepare(self, cpu, key, actor, pool, stride, work, battle, stack, top):
        assert actor == 7 and self.cpu is None and key in self.expected
        self.cpu, self.key = cpu, key
        self.pool, self.stride, self.work, self.battle = pool, stride, work, battle
        self.stack, self.top = stack, top
        self.entry = actor * stride
        self.record = pool + self.entry
        self.items = 0x22000000
        cpu.mem_map(self.items, 4096)
        for address, value in ((0x61b640, self.items), (0x61b650, 1), (0x61b630, 0)):
            cpu.mem_write(address, struct.pack("<I", value))

        # Do not paste the R9 stats onto R6: HP, EXP, bonus, gold, the
        # controlled capacity input and the pending loot all belong to R6.
        before = bytes(cpu.mem_read(pool, 10 * stride))
        fixture = bytearray(before)
        offsets = [0x4c0 + i * 4 for i in range(20)] + [0x1cbc + i * 4 for i in range(5)]
        fields = [(v, -1) for v in offsets + [work + 83 * 4]]
        fields.append((4 + 87 * 4, self.selector))
        for offset, value in fields:
            assert word(before, self.entry + offset) == 0
            write_word(fixture, self.entry + offset, value)
            if value:
                cpu.mem_write(self.record + offset, struct.pack("<i", value))
        assert cpu.mem_read(pool, 10 * stride) == fixture
        if not self.selector:
            self.reference_inputs[key] = bytes(fixture)
        else:
            comparison = bytearray(self.reference_inputs[key])
            write_word(comparison, self.entry + 4 + 87 * 4, self.selector)
            assert fixture == comparison
        self.initial = fixture
        self.battle_before = bytes(cpu.mem_read(battle, 1096))
        self.items_before = bytes(cpu.mem_read(self.items, 4096))
        if not self.rows:
            for contract in self.contracts.values():
                lo, hi = contract["start"], contract["end"]
                assert digest(cpu.mem_read(lo, hi - lo)) == contract["body_sha256"]

    def checkpoint(self, cpu, row):
        from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_ESP
        assert cpu is self.cpu and row == self.expected[self.key], self.key
        call, = row["boundary"]
        sp = cpu.reg_read(UC_X86_REG_ESP)
        assert cpu.reg_read(UC_X86_REG_EIP) == call["target"] == self.root_call["target"]
        stack_words = list(struct.unpack("<6i", cpu.mem_read(sp, 24)))
        assert stack_words == [self.root_call["return"], *call["args"]]
        assert stack_words[1] == 7 and stack_words[-2:] == [9, row["gold_record_after"]]
        # Verify every byte at the join before handing the same CPU to the audit.
        expected = self.initial
        write_word(expected, self.entry + 40, row["gold_record_after"])
        assert cpu.mem_read(self.pool, len(expected)) == expected
        assert cpu.mem_read(self.items, 4096) == self.items_before
        assert cpu.mem_read(self.battle, len(self.battle_before)) == self.battle_before
        self.rows.append(self.observe(cpu, row, sp, bytes(expected)))
        self.cpu = None

    def observe(self, cpu, row, sp, before):
        from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
        from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX

        ranges = [(c["start"], c["end"]) for c in self.contracts.values()]
        entries = {v["start"]: k for k, v in self.contracts.items()}
        calls = {c["site"]: c for c in self.contracts[ROOT]["calls"]}
        start, ret = self.root_call["target"], self.root_call["return"]
        actual = bytearray(before)
        image = cpu.mem_read(self.base, self.size)
        writes, globals_seen, fields, slots, trace, stops = [], [], [], [], [], []
        after_return = False

        def stop(m, kind, **detail):
            stops.append(dict(kind=kind, **detail))
            m.emu_stop()

        def code(m, pc, length, _):
            if after_return:
                if not ret <= pc < pc + length <= self.status["site"]:
                    stop(m, "unknown_caller_step", pc=pc)
                return
            if not any(lo <= pc < pc + length <= hi for lo, hi in ranges):
                stop(m, "unknown_step", pc=pc)
                return
            name = entries.get(pc)
            if name in ("CHAR_getInt", "CHAR_getCharPet", "CHAR_setInt",
                         "CHAR_getNewImagenumberFromEquip", "Other_DefcharWorkInt"):
                cur = m.reg_read(UC_X86_REG_ESP)
                site, a, b, who, field, value = struct.unpack("<6i", m.mem_read(cur, 24))
                if name == "CHAR_getInt":
                    if a != 7:
                        stop(m, "unqualified_actor_read", actor=a, field=b, site=trace[-1])
                        return
                    if b == 87:
                        fields.append(trace[-1])
                else:
                    call = calls.get(trace[-1])
                    if not call or call["target"] != pc or call["return"] != site:
                        stop(m, "unknown_direct_site", name=name, site=trace[-1])
                        return
                    if name == "CHAR_getCharPet":
                        if a != 7 or b != self.selector or b not in (0, 4):
                            stop(m, "unexpected_slot", actor=a, slot=b)
                            return
                        slots.append(b)
                    if name == "CHAR_setInt":
                        valid = who == 7 and (field in (10, 11) or
                            (self.selector == -1 and field == 1 and value == 0))
                        if not valid:
                            stop(m, "unexpected_integer", actor=who, field=field)
                            return
            trace.append(pc)

        def write(m, access, address, size, value, _):
            if self.stack <= address and address + size <= self.top:
                return
            site = m.reg_read(UC_X86_REG_EIP)
            offset = address - self.record
            if not after_return and size == 4 and (site, offset) in self.allowed_writes:
                old = word(actual, self.entry + offset)
                assert word(m.mem_read(address, 4), 0) == old
                write_word(actual, self.entry + offset, value)
                writes.append([offset, old, word(actual, self.entry + offset)])
                return
            if not after_return and len(globals_seen) < len(self.global_writes):
                known = self.global_writes[len(globals_seen)]
                if (site, address, size, value) == (
                        known["pc"], known["address"], known["size"], known["after"]):
                    assert word(image, address - self.base) == known["before"]
                    write_word(image, address - self.base, value)
                    globals_seen.append(address)
                    return
            stop(m, "unknown_store", pc=site, address=address, width=size)

        hooks = [cpu.hook_add(UC_HOOK_CODE, code), cpu.hook_add(UC_HOOK_MEM_WRITE, write)]
        try:
            cpu.emu_start(start, ret, count=50000)
            arrived = cpu.reg_read(UC_X86_REG_EIP) == ret
            if arrived:
                assert not stops and cpu.reg_read(UC_X86_REG_ESP) == sp + 4
                result = cpu.reg_read(UC_X86_REG_EAX)
                assert result == 1
                # Continue in the original caller only to the next call instruction.
                # Do not enter the status service or simulate its return value.
                after_return = True
                cpu.emu_start(ret, self.status["site"], count=32)
                assert cpu.reg_read(UC_X86_REG_EIP) == self.status["site"] and not stops
            else:
                result = None
                assert stops, (row["key"], self.selector, len(trace))
        finally:
            for handle in hooks:
                cpu.hook_del(handle)

        assert cpu.mem_read(self.pool, len(actual)) == actual
        assert cpu.mem_read(self.base, self.size) == image
        assert cpu.mem_read(self.battle, len(self.battle_before)) == self.battle_before
        assert cpu.mem_read(self.items, 4096) == self.items_before
        for off in (40, 4 + 58 * 4, self.work + 77 * 4, 4 + 87 * 4):
            assert word(actual, self.entry + off) == word(before, self.entry + off)
        shape = digest(json.dumps(writes, separators=(",", ":")).encode())
        self.traces.setdefault(shape, writes)
        return dict(key=row["key"], selector=self.selector, entry_sha256=digest(before),
                    after_sha256=digest(actual), caller_row_matched=True, same_cpu=True,
                    return_observed=arrived, return_value=result, steps=len(trace),
                    boundary=stops or [{"kind": "before_status_call", "site": self.status["site"]}],
                    field87_sites=fields, slots=slots, write_trace=shape,
                    actor_writes=len(writes), global_writes=len(globals_seen),
                    gold_before=row["controlled_gold9"], gold_entry=row["gold_record_after"],
                    gold_after=word(actual, self.entry + 40),
                    exp=word(actual, self.entry + 4 + 58 * 4),
                    pending_exp=word(actual, self.entry + self.work + 77 * 4),
                    whole_actor_pool_matches=True, whole_image_matches=True,
                    battle_and_item_pool_unchanged=True)


def run_audit(work, cached, derive, replay):
    import pefile
    r6 = prior("getexpgold-entry-r6", R6)
    r9 = prior("player-compliance-r9", R9)
    assert r6["cases"] == replay["cases"] and r6["exp_function"] == replay["exp_function"]
    assert r6["exe_sha256"] == replay["exe_sha256"] == r9["source"]["witness"]["member_sha256"]
    assert r9["prior_gold_write_report_sha256"] == R6 and replay["source"]["member_verified"]
    with pefile.PE(str(cached[0]), fast_load=True) as pe:
        header = pe.OPTIONAL_HEADER
        audit = Handoff(r6, r9, header.ImageBase, header.SizeOfImage)
    for selector in SELECTORS:
        audit.selector = selector
        check = derive(work, exp_stage=True, field_stage=True, gold_stage=True,
                       gold_return_stage=True, gold_write_stage=True, cached=cached, audit=audit)
        assert check["cases"] == r6["cases"] and audit.cpu is None
    assert len(audit.rows) == len(audit.expected) * len(SELECTORS)
    return dict(schema="stoneage.pet.payout_compliance_audit.r1",
                scope="R6 inputs plus empty inventory, empty roster, empty item pool and work 83 = -1. "
                      "Controlled selectors, no natural initial value, no status execution or complete payout.",
                source_member_sha256=replay["exe_sha256"], caller_sha256=R6, control_sha256=R9,
                original_cases=28, early_returns=10, live_cases=18,
                caller_return=audit.root_call["return"], status_call=audit.status["site"],
                cases=audit.rows, actor_write_traces=audit.traces,
                npc_locked=True, official_closures=0, full_native_payout=False)
