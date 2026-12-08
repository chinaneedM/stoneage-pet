"""Bounded recovered25 ordinary initial capture cap.

Three pinned descendant capture callers and matching headers agree on the
success-only reset, excess adjustment and initial display cap. Accepted
controlled original executions agree with the output pair (-4000, 60).
Actual loaded-master caller observations (PR392/393) additionally establish
pre-cap 100/73/0 and hidden adjustments -4000/-1300/0 in the controlled cases.
This pure projection starts from the observed pre-cap FIXAI, not an inferred
charm or a permanently current loyalty value.
"""
from dataclasses import dataclass

CAPTURE_INITIAL_CAP = 60


@dataclass(frozen=True)
class CaptureCapCandidate:
    variable_ai: int
    fixed_ai: int


def project_capture_cap(pre_cap_fixed_ai: int) -> CaptureCapCandidate:
    """Project only successful ordinary capture with the existing AI domain."""
    if type(pre_cap_fixed_ai) is not int:
        raise TypeError("explicit integer pre-cap FIXAI required")
    if not 0 <= pre_cap_fixed_ai <= 100:
        raise ValueError("pre-cap FIXAI outside bounded domain")
    excess = max(0, pre_cap_fixed_ai - CAPTURE_INITIAL_CAP)
    return CaptureCapCandidate(-100 * excess, pre_cap_fixed_ai - excess)


@dataclass(frozen=True)
class CaptureSettlementCandidate:
    pre_cap_fixed_ai: int
    variable_ai: int
    fixed_ai_at_return: int
    projected_later_refresh: int


def project_capture_settlement(*, owner_level, effective_charm, pet_level,
                               modai, owner_transmigration):
    """Compose accepted loyalty projection with the source-bounded initial capture cap.

    This is a success-only candidate, with zero hidden AI before the cap.
    Do not use the cap on later refreshes or confuse the immediate native
    WORKFIXAI write with a later x87 recalculation.
    """
    from tools.pet_recovered25_loyalty_model import visible_loyalty
    inputs = dict(owner_level=owner_level,effective_charm=effective_charm,
                  pet_level=pet_level,modai=modai,owner_valid=True,
                  owner_transmigration=owner_transmigration)
    pre = visible_loyalty(**inputs,variable_ai=0)
    settled = project_capture_cap(pre)
    refreshed = visible_loyalty(**inputs,variable_ai=settled.variable_ai)
    return CaptureSettlementCandidate(pre,settled.variable_ai,settled.fixed_ai,refreshed)
