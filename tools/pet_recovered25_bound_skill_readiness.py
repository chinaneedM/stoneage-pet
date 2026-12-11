"""Candidate recovered25 source-bound ordinary skill readiness, PET-owned.

Exact original enemy/group/template/skill tables and accepted native caller
receipts bind a limited set of observed weighted slots. Explicit RNG and
previous target are inputs. No default shared coordinator changes or fallback
to attack for refused callbacks. Other slots, carried commands and overlays
remain closed. This is reconstructed behavior, not original full battle replay.
"""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from types import MappingProxyType

from tools.pet_recovered25_rn_round import BoundBasicAI
from tools.pet_recovered25_rn_selector import PROFILE, parse_candidate, select_recovered25
from tools.stoneage_encount_chain_probe import configured_file, setup_values, parse_enemy, parse_group
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime, _active_enemybase_path
from tools.stoneage_recovered25_petskill_runtime import load_recovered25_petskill_runtime, _active_petskill_path
from tools.stoneage_recovered25_encounter_runtime import _enemy
from tools.stoneage_enemy_ai_model import EnemyAiTarget
from tools.stoneage_battle_round_model import (
    BattleCommand, BATTLE_COM_ATTACK, BATTLE_COM_GUARD, BATTLE_COM_NONE, BATTLE_COM_WAIT,
)
from tools.stoneage_battle_state_model import ACTIVE, resolve_persistent_ordinary_round
from tools.stoneage_local_runtime_session_coordinator import (
    LocalRuntimeBattleContext, LocalRuntimeSessionCoordinator,
)

ROOT = Path(__file__).resolve().parents[1]
CALLER = ROOT / "evidence/source-screen/recovered25-native-ai-skill-caller-r1.json"
CALLER_SHA = "90512a1c18ccc0fa47ba03c74c8ea456cf37d479144eadadafcdb59e6b9f2ec1"
SOURCE_HASHES = {
    "enemy": "cc7418d3b6726f1c458fef9e44a24696d05f076b67c62a56ed2293e26ae63bb6",
    "enemybase": "1be7d5226798f7abaabe1f1e74aa1533fcd10e3eaf43f6497d63afa91df3e8b7",
    "group": "4a02f2a3fa3d2dcf5589d8a2a560313c35d5a0a7e5e0589cc8df5f7df159ea8f",
    "skill": "f9cefefda40e3a5de9b8cdcb9f8d5c75cd768257bb9b12f7591e86d61fe2f6d4",
}
BASIC = {0: BATTLE_COM_NONE, 1: BATTLE_COM_ATTACK, 2: BATTLE_COM_GUARD}
CALLBACKS = {0: "PETSKILL_None", 1: "PETSKILL_NormalAttack", 2: "PETSKILL_NormalGuard"}
REFUSALS = {-1, 580}


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


class BoundSkillReadinessAI:
    # Reuse the previously accepted exact variant/template/participant binding
    # rather than creating a second notion of spawn identity.
    verify_spawn = BoundBasicAI.verify_spawn

    def __init__(self, *, data, setup):
        data, setup = Path(data), Path(setup)
        cfg = setup_values(setup)
        paths = {
            "enemy": configured_file(data, cfg, "enemyfile", ["enemy*.txt"]),
            "group": configured_file(data, cfg, "groupfile", ["group*.txt"]),
            "enemybase": _active_enemybase_path(data, setup),
            "skill": _active_petskill_path(data, setup),
        }
        def check_source():
            if {key: digest(path) for key, path in paths.items()} != SOURCE_HASHES:
                raise ValueError("original source table digest mismatch")
        check_source()
        raw = CALLER.read_bytes()
        if sha256(raw).hexdigest() != CALLER_SHA:
            raise ValueError("accepted native caller receipt digest mismatch")
        receipt = json.loads(raw)["continuation"]
        if receipt["mismatch_keys"] or receipt["source_case_count"] != 36:
            raise ValueError("unqualified native receipt")
        _, rows, bad, _, _ = parse_enemy(paths["enemy"])
        _, groups, gbad, _ = parse_group(paths["group"])
        master = load_recovered25_enemybase_runtime(data_dir=data, setup=setup)
        skill = load_recovered25_petskill_runtime(data_dir=data, setup=setup)
        check_source()
        byid, gs = {}, {}
        for row in rows:
            byid.setdefault(row["id"], row)
        for row in groups:
            gs.setdefault(row["id"], row)
        if bad or gbad or len(byid) != 2087 or len(skill.skills) != 147:
            raise ValueError("source parse or population drift")
        if -1 in skill.skills or 580 not in skill.skills:
            raise ValueError("negative/unregistered skill identity drift")
        if any(skill.skills[sid].function_name != cb for sid, cb in CALLBACKS.items()):
            raise ValueError("basic callback identity drift")
        refs = {eid for row in gs.values() for eid, weight in
                zip(row["enemyids"], row["enemyprobs"]) if eid >= 0 and weight > 0}
        variants, slots, cases = {}, {}, {}
        for key, prior in receipt["expectations"].items():
            if not prior["source_bound"]:
                continue
            eid, slot, sid = prior["enemy"], prior["slot"], prior["skill_id"]
            row = byid[eid]
            opt = parse_candidate(row["tactics_option"])
            if (not prior["group_referenced"] or eid not in refs or row["tactics"] != 1
                or row["act_condition_nonempty"] or row["tempno"] != prior["template"]
                or row["tactics_option"] != prior["option"] or not 0 <= slot < 7
                or opt.skill_weights[slot] <= 0
                or master.templates[row["tempno"]].skill_slot_ids[slot] != sid
                or sid not in BASIC and sid not in REFUSALS or (eid, slot) in slots):
                raise ValueError("qualified source slot drift")
            variants[eid] = _enemy(row)
            slots[eid, slot] = sid
            cases[key] = MappingProxyType(prior)
        if len(slots) != 36:
            raise ValueError("qualified weighted slot count mismatch")
        self.variants = MappingProxyType(variants)
        self.templates = master.templates
        self.slots = MappingProxyType(slots)
        self.cases = MappingProxyType(cases)

    def command_for_selection(self, spawn, choice, *, prior_target):
        d = choice.decision
        if d is None or d.kind != "skill":
            raise ValueError("selected action outside ordinary skill-only seam")
        eid, slot = spawn.variant.enemy_id, d.skill_slot
        if (eid, slot) not in self.slots:
            raise ValueError("unqualified weighted source slot")
        sid = self.slots[eid, slot]
        if spawn.template.skill_slot_ids[slot] != sid:
            raise ValueError("actual spawned template skill drift")
        if sid in REFUSALS:
            cmd = BattleCommand(BATTLE_COM_NONE, command2=prior_target, input_complete=False)
        else:
            cmd = BattleCommand(BASIC[sid], command2=d.target_slot, input_complete=True)
        return cmd, sid

    def command_for_actor(self, spawn, choice, *, prior_target, status):
        return self.command_for_selection(spawn, choice, prior_target=prior_target)

    def derive(self, coordinator, context, *, draws, prior_targets):
        return self._derive(coordinator, context, draws=draws, prior_targets=prior_targets)

    def _derive(self, coordinator, context, *, draws, prior_targets, allow_enemy_immobility=False):
        if not isinstance(coordinator, LocalRuntimeSessionCoordinator) or not isinstance(context, LocalRuntimeBattleContext):
            raise TypeError("actual coordinator and context required")
        if (context.world_profile != "recovered25"
            or coordinator.stack.profile.runtime_world_profile != context.world_profile
            or coordinator.stack.profile.contract_id != context.contract_id):
            raise ValueError("recovered25 context/contract required")
        state = context.persistent_battle_state
        if state is None or state.phase != ACTIVE:
            raise ValueError("active persistent battle required")
        if (state.carried_commands_by_participant_id or context.attack_magic_overlay is not None
            or state.ride_pet_runtime is not None or state.session.ride_pet is not None
            or any(getattr(state, name) is not None for name in
                ("nocast_overlay", "setmagicpet_overlay", "combined_overlay"))
            # The shared round engine materializes empty Vary/BecomeFox
            # containers after a normal round. Only actual runtime entries
            # are outside the bounded ordinary seam.
            or any(getattr(state, name) is not None
                   and getattr(state, name).runtime_by_participant_id
                   for name in ("vary_overlay", "becomefox_overlay"))):
            raise ValueError("carried commands, ride or overlay outside ordinary skill scope")
        if allow_enemy_immobility:
            enemy_ids={p.participant_id for p in state.session.enemies}
            for pid,runtime in state.base_status_runtime_by_participant_id.items():
                active={name for name in ("poison","paralysis","sleep","stone","drunk","confusion")
                        if getattr(runtime.status,name)}
                if active and (pid not in enemy_ids or active-{"paralysis","sleep","stone"}):
                    raise ValueError("active status outside direct enemy immobility candidate scope")
        elif any(any(getattr(runtime.status, name) for name in
                   ("poison", "paralysis", "sleep", "stone", "drunk", "confusion"))
               for runtime in state.base_status_runtime_by_participant_id.values()):
            raise ValueError("active status outside ordinary skill readiness scope")
        prior_commands = state.last_commands or {}
        inactive = set(state.ultimate_exited_participant_ids) | set(state.battle_exited_participant_ids)
        def alive(p):
            return p.participant_id not in inactive and state.hp_by_participant_id.get(p.participant_id, 0) > 0
        allies = tuple(p for p in (state.session.player, *state.session.allied_pets) if alive(p))
        enemies = tuple(p for p in state.session.enemies if alive(p))
        living = {p.participant_id for p in enemies}
        if set(draws) != living or set(prior_targets) != living:
            raise ValueError("exact living enemy RNG and prior target required")
        if any(type(t) is not int or not -1 <= t < 20 for t in prior_targets.values()):
            raise ValueError("invalid prior target")
        if any(p.participant_id not in state.slots for p in (*allies, *enemies)):
            raise ValueError("missing living slot")
        spawned = {s.participant.participant_id: s for s in context.spawned_enemies}
        if len(spawned) != len(context.spawned_enemies):
            raise ValueError("duplicate spawned identity")
        targets = tuple(EnemyAiTarget(state.slots[p.participant_id], p.participant_id, p.kind,
                                     state.hp_by_participant_id[p.participant_id]) for p in allies)
        commands, traces = {}, {}
        for actor in enemies:
            pid = actor.participant_id
            if pid not in spawned:
                raise ValueError("missing spawned identity")
            spawn = spawned[pid]
            self.verify_spawn(spawn, actor)
            if state.turn > 0 and pid not in prior_commands:
                raise ValueError("missing preceding reconstructed command")
            if pid in prior_commands and prior_targets[pid] != prior_commands[pid].command2:
                raise ValueError("prior target differs from preceding reconstructed command")
            choice = select_recovered25(spawn.variant.tactics_option, targets,
                                        raw_draws=draws[pid], profile=PROFILE)
            cmd, sid = self.command_for_actor(spawn, choice, prior_target=prior_targets[pid],
                status=state.base_status_runtime_by_participant_id[pid].status)
            commands[pid] = cmd
            traces[pid] = (sid, choice)
        return commands, traces, {p.participant_id for p in allies}

    def round(self, coordinator, context, *, draws, prior_targets, player_commands,
              initiative_random_subtracts, profiles, attack_rolls, defense_profile):
        commands, traces, allies = self.derive(coordinator, context, draws=draws,
                                                prior_targets=prior_targets)
        if set(player_commands) != allies or any(
            not isinstance(c, BattleCommand) or not c.input_complete or
            c.command1 not in (BATTLE_COM_ATTACK, BATTLE_COM_GUARD, BATTLE_COM_WAIT)
            for c in player_commands.values()
        ):
            raise ValueError("exact explicit basic allied commands required")
        result = resolve_persistent_ordinary_round(
            context.persistent_battle_state, commands={**player_commands, **commands},
            initiative_random_subtracts=initiative_random_subtracts, profiles=profiles,
            attack_rolls=attack_rolls, defense_profile=defense_profile,
        )
        return replace(context, persistent_battle_state=result.after), result, traces
