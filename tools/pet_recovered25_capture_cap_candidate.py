"""Candidate recovered25 initial capture cap, not an admitted runtime rule.

Three pinned descendant capture callers and matching headers agree on the
success-only reset, excess adjustment and initial display cap. Accepted
controlled original executions agree with the output pair (-4000, 60).
Real-record caller observation remains required before runtime integration.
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
