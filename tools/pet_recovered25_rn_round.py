"""Source-bound PET-owned basic battle command adapter, Recovered25 only.

No edits to the shared coordinator or common-version selector. Original source
hashes and accepted census bind full variant/template identity. The caller
explicitly supplies all RNG and opts into the bounded reconstructed round.
Skill/magic, carried commands, rescue and overlays remain outside this seam.
"""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from types import MappingProxyType
from tools.pet_recovered25_rn_selector import PROFILE,SOURCE_ENEMY_SHA,parse_candidate,select_recovered25
from tools.stoneage_encount_chain_probe import configured_file,setup_values,parse_enemy
from tools.stoneage_recovered25_encounter_runtime import _enemy
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime,_active_enemybase_path
from tools.stoneage_enemy_ai_model import EnemyAiTarget
from tools.stoneage_battle_round_model import (
    BattleCommand,BATTLE_COM_ATTACK,BATTLE_COM_GUARD,BATTLE_COM_WAIT,BATTLE_COM_ESCAPE,
    OrdinaryEscapeContext,OrdinaryEscapeRolls,
)
from tools.stoneage_battle_state_model import resolve_persistent_ordinary_round
from tools.stoneage_local_runtime_session_coordinator import (
    LocalRuntimeSessionCoordinator,LocalRuntimeBattleContext,
)
ENEMYBASE_SHA="1be7d5226798f7abaabe1f1e74aa1533fcd10e3eaf43f6497d63afa91df3e8b7"
CENSUS_SHA="459c4ec70eaf2f0b721fdec7701498585c74731b7068f26162430345faebc778"
CENSUS_PATH=Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-rn-selector-census-r1.json"

def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()

class BoundBasicAI:
    def __init__(self,*,data,setup,census=CENSUS_PATH):
        data,setup=Path(data),Path(setup)
        ep=configured_file(data,setup_values(setup),"enemyfile",["enemy*.txt"])
        bp=_active_enemybase_path(data,setup)
        if digest(ep)!=SOURCE_ENEMY_SHA or digest(bp)!=ENEMYBASE_SHA:
            raise ValueError("source table digest mismatch")
        raw=Path(census).read_bytes()
        if sha256(raw).hexdigest()!=CENSUS_SHA:
            raise ValueError("accepted census digest mismatch")
        report=json.loads(raw)
        _,rows,bad,_,_=parse_enemy(ep)
        master=load_recovered25_enemybase_runtime(data_dir=data,setup=setup)
        if bad or digest(ep)!=SOURCE_ENEMY_SHA or digest(bp)!=ENEMYBASE_SHA:
            raise ValueError("source changed or malformed")
        by_id={}
        for row in rows:by_id.setdefault(row["id"],row)
        if len(by_id)!=2087:
            raise ValueError("source row count mismatch")
        candidates=set(report["candidate_basic_enemy_ids"])
        if len(candidates)!=293:
            raise ValueError("candidate census count mismatch")
        variants={}
        for eid in candidates:
            row=by_id[eid]
            opt=parse_candidate(row["tactics_option"])
            if (row["tactics"]!=1 or row["act_condition_nonempty"] or
                opt.enemy_attack_ai_random_override is None or
                opt.total_weight<=0 or opt.magic_weight or any(opt.skill_weights) or
                row["tempno"] not in master.templates):
                raise ValueError("candidate source binding drift")
            variants[eid]=_enemy(row)
        self.variants=MappingProxyType(variants)
        self.templates=master.templates
        self.source_rows=MappingProxyType({k:MappingProxyType(v) for k,v in by_id.items()})

    def verify_spawn(self,spawn,current):
        variant=spawn.variant
        eid=variant.enemy_id
        if eid not in self.variants or variant!=self.variants[eid]:
            raise ValueError("unqualified or changed source variant")
        if spawn.template!=self.templates.get(variant.tempno):
            raise ValueError("changed source template")
        if (current.participant_id!=spawn.participant.participant_id or
            current.kind!="enemy" or current.side!="enemy" or
            current.source_variant_id!=eid or current.source_template_id!=variant.tempno or
            spawn.participant.source_variant_id!=eid or
            spawn.participant.source_template_id!=variant.tempno):
            raise ValueError("current spawned identity drift")

    def derive(self,coordinator,context,*,draws):
        if not isinstance(coordinator,LocalRuntimeSessionCoordinator) or not isinstance(context,LocalRuntimeBattleContext):
            raise TypeError("actual shared coordinator and battle context required")
        if (context.world_profile!="recovered25" or
            coordinator.stack.profile.runtime_world_profile!=context.world_profile or
            coordinator.stack.profile.contract_id!=context.contract_id):
            raise ValueError("recovered25 context/contract required")
        state=context.persistent_battle_state
        if state is None or state.phase!="active":
            raise ValueError("active persistent battle required")
        if (state.carried_commands_by_participant_id or context.attack_magic_overlay is not None
            or state.ride_pet_runtime is not None or state.session.ride_pet is not None
            or any(getattr(state,name) is not None for name in (
                "nocast_overlay","setmagicpet_overlay","combined_overlay"))
            or any(getattr(state,name) is not None
                   and getattr(state,name).runtime_by_participant_id
                   for name in ("vary_overlay","becomefox_overlay"))):
            raise ValueError("carried commands, ride or overlay outside basic scope")
        inactive=set(state.ultimate_exited_participant_ids)|set(state.battle_exited_participant_ids)
        def alive(p):
            return p.participant_id not in inactive and state.hp_by_participant_id.get(p.participant_id,0)>0
        opponents=tuple(p for p in (state.session.player,*state.session.allied_pets) if alive(p))
        enemies=tuple(p for p in state.session.enemies if alive(p))
        expected={p.participant_id for p in enemies}
        if set(draws)!=expected:
            raise ValueError("raw draws must cover exactly living enemies")
        spawned={s.participant.participant_id:s for s in context.spawned_enemies}
        if len(spawned)!=len(context.spawned_enemies):
            raise ValueError("duplicate spawned identity")
        if any(p.participant_id not in state.slots for p in (*opponents,*enemies)):
            raise ValueError("missing living slot")
        targets=tuple(EnemyAiTarget(state.slots[p.participant_id],p.participant_id,p.kind,
                                    state.hp_by_participant_id[p.participant_id]) for p in opponents)
        commands={}; traces={}
        for p in enemies:
            pid=p.participant_id
            if pid not in spawned:
                raise ValueError("missing spawned identity")
            spawn=spawned[pid]
            self.verify_spawn(spawn,p)
            selected=select_recovered25(spawn.variant.tactics_option,targets,
                                        raw_draws=draws[pid],profile=PROFILE)
            d=selected.decision
            if d is None or d.kind not in ("attack","guard","escape"):
                raise ValueError("no executable basic decision")
            commands[pid]=(BattleCommand(BATTLE_COM_ATTACK,command2=d.target_slot)
                           if d.kind=="attack" else
                           BattleCommand(BATTLE_COM_GUARD if d.kind=="guard" else BATTLE_COM_ESCAPE))
            traces[pid]=selected
        return commands,traces,{p.participant_id for p in opponents}

    def round(self,coordinator,context,*,draws,player_commands,
              initiative_random_subtracts,profiles,attack_rolls,defense_profile,
              enemy_escape_rolls=None,opponent_abio=None):
        commands,traces,opponents=self.derive(coordinator,context,draws=draws)
        if set(player_commands)!=opponents or any(
            not isinstance(c,BattleCommand) or c.command1 not in (BATTLE_COM_ATTACK,BATTLE_COM_GUARD,BATTLE_COM_WAIT)
            for c in player_commands.values()):
            raise ValueError("explicit basic commands required for exact living opponents")
        state=context.persistent_battle_state
        escape_ids={pid for pid,c in commands.items() if c.command1==BATTLE_COM_ESCAPE}
        er=dict(enemy_escape_rolls or {}); abio=dict(opponent_abio or {})
        if set(er)!=escape_ids or any(not isinstance(v,OrdinaryEscapeRolls) for v in er.values()):
            raise ValueError("exact selected enemy escape RNG required")
        if set(abio)!=(opponents if escape_ids else set()) or any(type(v) is not bool for v in abio.values()):
            raise ValueError("exact explicit opponent ABIO required")
        combined={**player_commands,**commands}
        if not escape_ids:
            updated,result=coordinator.resolve_persistent_attack_wait_round(
                context,commands=combined,initiative_random_subtracts=initiative_random_subtracts,
                profiles=profiles,attack_rolls=attack_rolls,defense_profile=defense_profile)
        else:
            # Shared lower-level round engine, same escape context fields as
            # the existing shared enemy-AI escape coordinator.
            spawned={s.participant.participant_id:s for s in context.spawned_enemies}
            contexts={}
            for pid in escape_ids:
                rare=spawned[pid].template.rare
                if rare is None or pid not in state.escape_count_by_participant_id:
                    raise ValueError("escape source/counter missing")
                contexts[pid]=OrdinaryEscapeContext(
                    stored_escape_count_before=state.escape_count_by_participant_id[pid],
                    actor_rare=rare,opponent_abio_by_participant_id=abio,
                    pvp=False,forced_exit=False)
            result=resolve_persistent_ordinary_round(state,commands=combined,
                initiative_random_subtracts=initiative_random_subtracts,
                profiles=profiles,attack_rolls=attack_rolls,defense_profile=defense_profile,
                escape_contexts=contexts,escape_rolls=er)
            updated=replace(context,persistent_battle_state=result.after)
        return updated,result,traces
