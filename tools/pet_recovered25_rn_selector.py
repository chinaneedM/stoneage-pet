"""Recovered25 source-qualified normal AI command selection (candidate seam).

Evidence: PR631 and recovered25-ai-rn-native-target-diagnostic-r1.json.
Only scope ALL (1), selector random/HP max/HP min (1/2/3), observed rn
values and action weights are admitted. No skill execution, action condition,
extended scope or historic startup FPU state is assumed. Common model unchanged.
Raw draws are externally supplied; 53-bit-or-better reference arithmetic is
explicit. This is not the historical random generator or a live battle.
"""
from dataclasses import dataclass
import re
from tools.stoneage_enemy_ai_model import (
    EnemyAiDecision, EnemyAiTarget, ATTACK, GUARD, MAGIC, ESCAPE, SKILL,
    parse_normal_enemy_ai_options, _weighted_mode, _target_candidates,
)

PROFILE="recovered25_normal_ai_cygwin_31bit_reference_r1"
DENOM=1<<31
MAX_WEIGHT=65536  # conservative exact arithmetic domain, not a source maximum
SOURCE_ENEMY_SHA="cc7418d3b6726f1c458fef9e44a24696d05f076b67c62a56ed2293e26ae63bb6"
SOURCE_EXE_SHA="d5b08dbcbf9e8736ba8598e38e5901f123d2bff544a9cae53a9ff88ce1971e00"

def parse_candidate(text):
    """Conservative source grammar, fail closed on unobserved syntax."""
    seen={}
    for part in text.split("|"):
        if not part:
            continue
        tag,sep,payload=part.partition(":")
        if not sep or tag not in {"at","gu","ma","es","wa","rn"} or tag in seen:
            raise ValueError("unqualified option syntax")
        pieces=payload.split(";")
        if pieces and pieces[-1]=="" and len(pieces)>1:
            pieces.pop()
        if tag=="at" and len(pieces)!=3:
            raise ValueError("unqualified at arity")
        if tag in {"gu","ma","es","rn"} and len(pieces)!=1:
            raise ValueError("unqualified scalar arity")
        if tag=="wa" and len(pieces)>7:
            raise ValueError("unqualified skill arity")
        if any(not re.fullmatch(r"[0-9]{1,9}",p) and not (p=="" and tag in {"rn","wa"}) for p in pieces):
            raise ValueError("unqualified numeric token")
        seen[tag]=pieces
    options=parse_normal_enemy_ai_options(text)
    if options.total_weight>MAX_WEIGHT:
        raise ValueError("weight exceeds exact reference domain")
    if options.enemy_attack_ai_random_override not in (None,0,2,3):
        raise ValueError("unverified rn value")
    if options.attack_weight or any(options.skill_weights):
        if options.target_scope!=1:
            raise ValueError("unverified target scope")
        if options.target_selection not in (1,2,3):
            raise ValueError("unverified target selector")
    return options

def bucket(raw,span):
    """floor(span*raw/2^31), exact for the admitted reference domain."""
    if type(raw) is not int or not 0<=raw<DENOM:
        raise ValueError("raw RNG must be an unsigned 31-bit integer")
    if type(span) is not int or not 1<=span<=MAX_WEIGHT:
        raise ValueError("unqualified RNG span")
    return raw*span//DENOM

@dataclass(frozen=True)
class Selection:
    decision: EnemyAiDecision | None
    draws: tuple[tuple[str,int,int,int],...]
    # A skill selection is an intent only, never proof of callback execution.
    reason: str

def select_recovered25(option_text, targets, *, raw_draws, profile,
                       action_condition_nonempty=False):
    if profile!=PROFILE:
        raise ValueError("explicit source-qualified profile required")
    if action_condition_nonempty:
        raise ValueError("unverified action condition")
    opt=parse_candidate(option_text)
    targets=tuple(targets)
    if len({t.slot for t in targets})!=len(targets):
        raise ValueError("duplicate opposing slots")
    seq=tuple(raw_draws)
    if any(type(v) is not int or not 0<=v<DENOM for v in seq):
        raise ValueError("raw RNG must be an unsigned 31-bit integer")
    consumed=[]
    def draw(label,span):
        if len(consumed)>=len(seq):
            raise ValueError("missing explicit RNG draw: "+label)
        raw=seq[len(consumed)]
        value=bucket(raw,span)
        consumed.append((label,raw,span,value))
        return value
    def done(decision,reason):
        if len(consumed)!=len(seq):
            raise ValueError("unused explicit RNG draws")
        return Selection(decision,tuple(consumed),reason)
    if opt.total_weight==0:
        return done(None,"zero_weight")
    kind,slot=_weighted_mode(opt,mode_roll=draw("mode",opt.total_weight))
    if kind==GUARD or kind==ESCAPE:
        return done(EnemyAiDecision(kind),"basic_command")
    if kind==MAGIC:
        return done(None,"magic_unverified")
    candidates=_target_candidates(targets,scope=1)
    if not candidates:
        return done(None,"no_target")
    if opt.target_selection==1:
        target=candidates[draw("target",len(candidates))]
    else:
        # Strict comparisons in original scan preserve first slot on ties.
        target=(max if opt.target_selection==2 else min)(candidates,key=lambda x:x.hp)
        rn=1 if opt.enemy_attack_ai_random_override is None else opt.enemy_attack_ai_random_override
        if draw("override",rn+1)==0:
            target=candidates[draw("target",len(candidates))]
    return done(EnemyAiDecision(kind,target_slot=target.slot,skill_slot=slot),
                "skill_intent_only" if kind==SKILL else "basic_command")
