"""Source-scoped recovered25 visible loyalty projection.

Double constants and 64-bit x87 significand with nearest-even intermediate
rounding reproduce the 100 accepted native observations. This is not a
global version policy or a claim about historical process-wide FPU state.
Owner effective charm is an explicit WORKFIXCHARM input, not raw CHARM.
"""
from fractions import Fraction
from tools.pet_recovered25_rebirth_total_replay import round_binary

BASE=Fraction.from_float(float.fromhex("0x1.199999999999ap+0"))
DELTA=Fraction.from_float(float.fromhex("0x1.47ae147ae147bp-7"))


def visible_loyalty(*, owner_level, effective_charm, pet_level, modai,
                    variable_ai, owner_valid, owner_transmigration):
    if type(owner_valid) is not bool:
        raise TypeError("explicit owner validity required")
    if any(type(v) is not int for v in (owner_level,effective_charm,pet_level,
                                       modai,variable_ai,owner_transmigration)):
        raise TypeError("explicit integer loyalty inputs required")
    if not 0<=owner_transmigration or owner_transmigration!=0:
        raise ValueError("transmigrated owner correction is not admitted")
    if not owner_valid:
        return 0
    if not (1<=owner_level<=199 and 1<=pet_level<=199 and
            0<=effective_charm<=100 and -10000<=variable_ai<=10000 and
            -(2**31)<=modai<2**31):
        raise ValueError("outside bounded loyalty input domain")
    modai=modai if modai>0 else 100
    if pet_level*modai>=2**31:
        raise ValueError("native integer denominator overflow")
    r=lambda x:round_binary(x,64)
    base=min(100,int(r(r(r(Fraction(owner_level*effective_charm)*BASE)
                         /Fraction(pet_level*modai))*100)))
    delta=r(Fraction(variable_ai)*DELTA)
    return max(0,min(100,int(r(Fraction(base)+delta))))
