"""Unified recovered25 source-qualified AI round.

The two previously accepted source sets retain their original identities and
skill-slot limits. Direct modes on mixed weighted variants reuse the same
qualified selector and reconstructed basic commands; these are integration
candidates, not a new native full-turn evidence claim. No shared production
gate changes, inferred draws, status/overlay expansion or skill fallback.
"""
from dataclasses import replace
from types import MappingProxyType
from tools.pet_recovered25_bound_skill_readiness import BoundSkillReadinessAI
from tools.pet_recovered25_rn_round import BoundBasicAI
from tools.pet_recovered25_direct_outer_commit import direct_commit
from tools.stoneage_battle_round_model import (
    BattleCommand, BATTLE_COM_ATTACK, BATTLE_COM_GUARD, BATTLE_COM_WAIT,
    BATTLE_COM_ESCAPE, BATTLE_COM_NONE, OrdinaryEscapeContext, OrdinaryEscapeRolls,
)
from tools.stoneage_battle_state_model import resolve_persistent_ordinary_round
from tools.stoneage_battle_status_model import base_status_can_move


class UnifiedBoundAI(BoundSkillReadinessAI):
    def __init__(self, *, data, setup):
        super().__init__(data=data, setup=setup)
        basic = BoundBasicAI(data=data, setup=setup)
        self.basic_ids = frozenset(basic.variants)
        self.skill_ids = frozenset(self.variants)
        if self.basic_ids & self.skill_ids or self.templates != basic.templates:
            raise ValueError("accepted source sets overlap or master tables disagree")
        self.variants = MappingProxyType({**basic.variants, **self.variants})

    def command_for_selection(self, spawn, choice, *, prior_target):
        d = choice.decision
        if d is None:
            raise ValueError("unqualified or empty AI decision")
        if d.kind == "skill":
            return super().command_for_selection(spawn, choice, prior_target=prior_target)
        if d.kind in ("attack","guard","escape"):
            # This adapter executes the ordinary enemy GROUP wrapper only,
            # with active statuses excluded by the inherited admission gate.
            cmd,target,_=direct_commit(d.kind,d.target_slot if d.kind=="attack" else None,
                prior_target=prior_target,side=1,wrapper="all",can_move=True)
            return BattleCommand(cmd,command2=target),None
        raise ValueError("unqualified AI mode")

    def round(self, coordinator, context, *, draws, prior_targets, player_commands,
              initiative_random_subtracts, profiles, attack_rolls, defense_profile,
              enemy_escape_rolls=None, opponent_abio=None, tie_break_order=None):
        commands, traces, allies = self.derive(coordinator, context, draws=draws,
                                                prior_targets=prior_targets)
        if set(player_commands) != allies or any(
            not isinstance(c, BattleCommand) or not c.input_complete or
            c.command1 not in (BATTLE_COM_ATTACK, BATTLE_COM_GUARD, BATTLE_COM_WAIT)
            for c in player_commands.values()
        ):
            raise ValueError("exact explicit basic allied commands required")
        state = context.persistent_battle_state
        escape_ids = {pid for pid, cmd in commands.items() if cmd.command1 == BATTLE_COM_ESCAPE}
        er = dict(enemy_escape_rolls or {})
        abio = dict(opponent_abio or {})
        if set(er) != escape_ids or any(not isinstance(v, OrdinaryEscapeRolls) for v in er.values()):
            raise ValueError("exact selected enemy escape RNG required")
        if set(abio) != (allies if escape_ids else set()) or any(type(v) is not bool for v in abio.values()):
            raise ValueError("exact explicit opponent ABIO required")
        spawned = {s.participant.participant_id:s for s in context.spawned_enemies}
        contexts = {}
        for pid in escape_ids:
            rare = spawned[pid].template.rare
            if rare is None or pid not in state.escape_count_by_participant_id:
                raise ValueError("escape source/counter missing")
            contexts[pid] = OrdinaryEscapeContext(
                stored_escape_count_before=state.escape_count_by_participant_id[pid],
                actor_rare=rare, opponent_abio_by_participant_id=abio,
                pvp=False, forced_exit=False)
        result = resolve_persistent_ordinary_round(
            state, commands={**player_commands, **commands},
            initiative_random_subtracts=initiative_random_subtracts, profiles=profiles,
            attack_rolls=attack_rolls, defense_profile=defense_profile,
            escape_contexts=contexts, escape_rolls=er, tie_break_order=tie_break_order,
        )
        return replace(context, persistent_battle_state=result.after), result, traces


class DirectImmobilityCandidateAI(UnifiedBoundAI):
    """Opt-in PET candidate; default UnifiedBoundAI admission is unchanged.

    Only direct attack/guard/escape and enemy base paralysis/sleep/stone.
    No active allied status, skill callbacks, other effects or overlays.
    Original source selection draws and prior target checks remain mandatory.
    Operate on the actual immutable persistent state; no status-free projection.
    """
    def derive(self, coordinator, context, *, draws, prior_targets):
        return self._derive(coordinator, context, draws=draws,
                            prior_targets=prior_targets, allow_enemy_immobility=True)

    def command_for_actor(self, spawn, choice, *, prior_target, status):
        d=choice.decision
        if d is None or d.kind not in ("attack","guard","escape"):
            raise ValueError("selected action outside direct enemy immobility candidate scope")
        cmd,target,_=direct_commit(d.kind,d.target_slot if d.kind=="attack" else None,
            prior_target=prior_target,side=1,wrapper="all",can_move=base_status_can_move(status))
        return BattleCommand(cmd,command2=target),None


class SuccessfulSkillImmobilityCandidateAI(DirectImmobilityCandidateAI):
    """Opt-in direct and source-qualified successful basic skill commands.

    Refused callbacks preserve native prior mode and command fields. Their
    round-entry semantics are not yet qualified, so refuse them here rather
    than silently assuming an incomplete command. Other status families,
    overlays and active allied status retain the inherited strict scope.
    """
    def command_for_actor(self, spawn, choice, *, prior_target, status):
        if choice.decision is None or choice.decision.kind!="skill":
            return super().command_for_actor(spawn, choice, prior_target=prior_target,status=status)
        cmd,sid=BoundSkillReadinessAI.command_for_selection(self,spawn,choice,prior_target=prior_target)
        if not cmd.input_complete or sid not in (0,1,2):
            raise ValueError("refused callback outside qualified successful skill immobility scope")
        if not base_status_can_move(status):
            cmd=replace(cmd,command1=BATTLE_COM_NONE)
        return cmd,sid
