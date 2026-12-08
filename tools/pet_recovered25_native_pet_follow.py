"""Observe the native follow-item decision on an allocated item instance."""

from collections import Counter
from hashlib import sha256
import struct


STACK = 0x29000000
STOP = STACK + 0x100
OWNER, TARGET, FOLLOWER = 1, 2, 3
FOLLOW_WINDOW = (0x502A40, 0x502CA0)
ITEM_ACCESSORS = ((0x4F71B0, 0x4F7220), (0x4F76E0, 0x4F7780))


def observe_follow(cpu, take, names, callback, item_index, argument_pointer, level_limit):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EFLAGS, UC_X86_REG_EIP, UC_X86_REG_ESP

    begin, end = FOLLOW_WINDOW
    assert callback == begin and names[begin] == "ITEM_petFollow"
    body = take(begin, end-begin)
    code_sha256 = sha256(body).hexdigest()
    assert code_sha256 == "b1b73219b21fdc87097fc9746bc3f0862769755d12d07383906033f12de8e8b0"
    windows = (FOLLOW_WINDOW, *ITEM_ACCESSORS)
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    callers = {}
    for lo, hi in windows:
        for ins in cs.disasm(take(lo, hi-lo), lo):
            if ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM:
                address = ins.operands[0].imm
                callers[address, ins.address+ins.size] = names.get(address)
    cpu.mem_map(STACK, 0x2000)

    def trial(*, owner_slot=4, level=level_limit, loyalty=0, battle=False, follower=-1,
              stale=False, valid_target=True, valid_item=True, follow_result=1):
        sp = STACK+0x1700
        cpu.mem_write(sp, struct.pack("<IIII", STOP, OWNER, TARGET, 6))
        cpu.reg_write(UC_X86_REG_ESP, sp)
        cpu.reg_write(UC_X86_REG_EFLAGS, 2)
        controlled = Counter()
        slots, follow, resets, notifications, getters = [], [], [], [], []

        def keep_item_immutable(_machine, _access, address, size, _value, _data):
            if not STACK <= address <= STACK+0x2000-size:
                raise ValueError("follow decision wrote outside its isolated stack")

        def dispatch(machine, addr, size, _data):
            if any(lo <= addr and addr+size <= hi for lo, hi in windows):
                if addr in (0x4F71B0, 0x4F76E0):
                    getters.append(names[addr])
                return
            cur = machine.reg_read(UC_X86_REG_ESP)
            ret, a, b, c, d, e = struct.unpack("<I5i", machine.mem_read(cur, 24))
            function = callers.get((addr, ret))
            value = 0
            if function == "CHAR_getWorkInt":
                assert (c, d) in ((OWNER, 0x74), (TARGET, 0x24))
                value = loyalty if c == TARGET else follower
            elif function == "CHAR_CHECKINDEX":
                assert c in (TARGET, FOLLOWER)
                value = int(valid_target if c == TARGET else not stale)
            elif function == "CHAR_CHECKJOINENEMY":
                assert a == OWNER
                value = int(battle)
            elif function == "CHAR_setWorkInt":
                assert (c, d, e) == (OWNER, 0x74, -1)
                resets.append(e)
            elif function == "CHAR_talkToCli":
                assert a == OWNER
                notifications.append(c)
            elif function == "CHAR_getItemIndex":
                assert (c, d) == (OWNER, 6)
                value = item_index if valid_item else 0
            elif function == "sscanf":
                assert a == argument_pointer and take(b, 3) == b"%d\0" and STACK <= c <= STACK+0x2000-4
                option = bytes(machine.mem_read(a, 64)).split(b"\0", 1)[0]
                assert int(option) == level_limit
                machine.mem_write(c, struct.pack("<i", level_limit))
                value = 1
            elif function == "CHAR_getInt":
                assert (a, b) == (TARGET, 8)
                value = level
            elif function == "CHAR_getCharPet":
                assert a == OWNER
                slots.append(b)
                value = TARGET if b == owner_slot else -1
            elif function == "PET_dropPetFollow":
                assert (a, b, c, d, e) == (OWNER, owner_slot, -1, -1, -1)
                follow.append(b)
                value = follow_result
            else:
                raise ValueError(f"unadmitted follow dependency at {addr:#x}, return {ret:#x}")
            controlled[function] += 1
            machine.reg_write(UC_X86_REG_ESP, cur+4)
            machine.reg_write(UC_X86_REG_EAX, value & 0xffffffff)
            machine.reg_write(UC_X86_REG_EIP, ret)

        hooks = (cpu.hook_add(UC_HOOK_CODE, dispatch), cpu.hook_add(UC_HOOK_MEM_WRITE, keep_item_immutable))
        try:
            cpu.emu_start(callback, STOP, count=10000)
            assert cpu.reg_read(UC_X86_REG_EIP) == STOP and cpu.reg_read(UC_X86_REG_ESP) == sp+4
        finally:
            for hook in hooks:
                cpu.hook_del(hook)
        return {"scanned_slots": slots, "follow_requested_at_slots": follow, "existing_follow_reset_to": resets,
                "notification_addresses": notifications, "native_item_accessors": getters,
                "controlled_dependencies": dict(controlled)}

    cases = {
        "at_limit_loyalty_zero": trial(),
        "over_limit": trial(level=level_limit+1),
        "in_battle": trial(battle=True),
        "already_following": trial(follower=FOLLOWER),
        "stale_follower": trial(follower=FOLLOWER, stale=True),
        "sixth_slot_only": trial(owner_slot=5),
        "missing_item": trial(valid_item=False),
        "invalid_target": trial(valid_target=False),
        "follow_boundary_failure": trial(follow_result=0),
    }
    reaches_follow = {key for key, case in cases.items() if case["follow_requested_at_slots"] == [4]}
    assert reaches_follow == {"at_limit_loyalty_zero", "stale_follower", "follow_boundary_failure"}
    assert cases["sixth_slot_only"]["scanned_slots"] == list(range(5))
    assert cases["stale_follower"]["existing_follow_reset_to"] == [-1]
    assert cases["missing_item"]["native_item_accessors"] == ["ITEM_CHECKINDEX"]
    assert cases["at_limit_loyalty_zero"]["native_item_accessors"] == ["ITEM_CHECKINDEX", "ITEM_getChar"]
    assert cases["follow_boundary_failure"]["notification_addresses"] and not cases["at_limit_loyalty_zero"]["notification_addresses"]
    return {"native_use_callback_executed": True, "callback_window_sha256": code_sha256, "item_level_limit": level_limit,
            "cases": cases, "actual_pet_follow_effect_executed": False, "live_player_or_pet_state_used": False}
