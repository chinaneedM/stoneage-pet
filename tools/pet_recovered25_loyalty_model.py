"""Source-scoped recovered25 visible loyalty projection.

The replay uses double constants and nearest-even rounding with a 64-bit
x87 significand. For a transmigrated owner, the signed level adjustment
is applied before the final clamp. Effective charm is the caller's
WORKFIXCHARM value.
"""
from fractions import Fraction
from tools.pet_recovered25_rebirth_total_replay import round_binary

BASE = Fraction.from_float(float.fromhex("0x1.199999999999ap+0"))
DELTA = Fraction.from_float(float.fromhex("0x1.47ae147ae147bp-7"))


def visible_loyalty(*, owner_level, effective_charm, pet_level, modai,
                    variable_ai, owner_valid, owner_transmigration):
    if type(owner_valid) is not bool:
        raise TypeError("explicit owner validity required")
    if any(type(value) is not int for value in (
        owner_level, effective_charm, pet_level, modai, variable_ai,
        owner_transmigration,
    )):
        raise TypeError("explicit integer loyalty inputs required")
    if not 0 <= owner_transmigration < 2**31:
        raise ValueError("outside native owner transmigration count domain")
    if not owner_valid:
        return 0
    if not (1 <= owner_level <= 199 and 1 <= pet_level <= 199
            and 0 <= effective_charm <= 100 and -10000 <= variable_ai <= 10000
            and -(2**31) <= modai < 2**31):
        raise ValueError("outside bounded loyalty input domain")
    modai = modai if modai > 0 else 100
    denominator = pet_level * modai
    if denominator >= 2**31:
        raise ValueError("native integer denominator overflow")
    scaled_charm = round_binary(Fraction(owner_level * effective_charm) * BASE, 64)
    fraction = round_binary(scaled_charm / denominator, 64)
    base = min(100, int(round_binary(fraction * 100, 64)))
    delta = round_binary(Fraction(variable_ai) * DELTA, 64)
    current = int(round_binary(Fraction(base) + delta, 64))
    if owner_transmigration > 0:
        current += int(Fraction(140 - owner_level, 2))
    return max(0, min(100, current))
