"""Replay a walk from a fresh local starter session into an admitted encounter."""

from argparse import ArgumentParser
from collections import defaultdict, deque
from dataclasses import replace
from functools import cache
from heapq import heappop, heappush
from itertools import count
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import MappingProxyType, SimpleNamespace

from tools.pet_recovered25_owned_basic_skill import resolve_owned_basic_skill
from tools.pet_recovered25_capture_rebirth_factory import CAPTURE_LOYALTY, resolve_capture_round_with_loyalty
from tools.pet_recovered25_rebirth_shared_session import META, read_owned_pet_loyalty
from tools.pet_recovered25_starter_new_game_candidate import SourceStarterMasters, digest
from tools.pet_recovered25_starter_owned import OwnedStarterPlayerFactory, verified_grant_evidence
from tools.pet_recovered25_starter_selection import Recovered25StarterSelection
from tools.stoneage_battle_round_model import (
    BATTLE_COM_ATTACK, BATTLE_COM_CAPTURE, BATTLE_COM_GUARD, BATTLE_COM_WAIT, BattleCombatProfile,
    BattleCommand, OrdinaryAttackRolls, OrdinaryCaptureContext, OrdinaryCaptureRolls,
)
from tools.stoneage_encount_chain_probe import parse_encount
from tools.stoneage_encounter_frequency_model import ROLL_MODULUS
from tools.stoneage_enemy_ai_petskill_bridge import NORMAL_ATTACK, NORMAL_GUARD
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_recovered25_encounter_runtime import _area
from tools.stoneage_recovered25_local_runtime_stack_smoke import _first_weighted_roll, _walk_to_ordinary_encounter
from tools.stoneage_singleplayer_domain import EncounterRolls, HistoricalStaticData, MapPosition, PersistentPlayerState, PetSkill, PetSlot, PlayerState
from tools.stoneage_tw10_25_encounter_bridge import active_encounter_area
from tools.stoneage_singleplayer_persistence import decode_persistent_state
from tools.stoneage_pet_growth_model import PetLevelGrowthRolls, RANK_ROLL_RANGES


ROOT = Path(__file__).resolve().parents[1]
CARDINAL = ((1, 0), (0, 1), (-1, 0), (0, -1))
MATERIALIZABLE_SOURCE_FLOOR = 100


def _add_materializable_encounters(stack, data):
    """Admit the established single-floor source sample for this replay only."""
    source_path = ROOT / ".shared-governance/research/recovered/STONEAGE-O21-ENCOUNTER-TWO-NAMED-PET-SOURCE-R1.json"
    source = json.loads(source_path.read_bytes())["original_sources"]
    for name in ("encount.txt", "group1.txt", "enemy.txt", "enemybase.txt"):
        assert digest(data / name) == source[name]["sha256"]
    adapter = stack.encounter_runtime
    floor = MATERIALIZABLE_SOURCE_FLOOR
    assert floor in stack.world_adapter.topology.maps and all(area.floor != floor for area in adapter.encounter_areas)
    _, rows, malformed, _ = parse_encount(data / "encount.txt")
    assert not malformed
    extra = tuple(_area(row) for row in rows if row["floor"] == floor)
    assert len(extra) == 45 and len({area.index for area in extra}) == 45
    areas = tuple(sorted((*adapter.encounter_areas, *extra), key=lambda area: area.index))
    static = HistoricalStaticData(
        encounter_areas=areas, encounter_groups=adapter.groups, enemy_variants=adapter.enemies,
    )
    defects = tuple(area.index for area in extra if any(
        gid >= 0 and weight > 0 and gid not in adapter.groups for gid, weight in area.group_slots
    ))
    return replace(stack, encounter_runtime=SimpleNamespace(
        encounter_areas=areas, groups=static.encounter_groups, enemies=static.enemy_variants, static_data=static,
        specimen_defect_area_indices=(*adapter.specimen_defect_area_indices, *defects),
    ))


def _encounter_candidates(stack):
    adapter = stack.encounter_runtime
    defects = set(adapter.specimen_defect_area_indices)
    candidates = {}
    for area in adapter.encounter_areas:
        if (area.floor != MATERIALIZABLE_SOURCE_FLOOR or area.index in defects or area.zorder <= 0
                or not 0 <= area.probability_min <= area.probability_max < ROLL_MODULUS
                or area.probability_max == 0):
            continue
        groups = area.resolved_group_choices(adapter.groups, ())
        for group, weight in groups:
            if weight <= 0:
                continue
            choices = group.resolved_enemy_choices(adapter.enemies)
            if any(variant.tempno not in stack.enemybase_runtime.templates for variant, _ in choices):
                continue
            variant = next((
                variant for variant, chance in choices
                if chance > 0 and variant.create_max > 0 and 1 <= variant.choose_level(0) <= 10
            ), None)
            if variant is None:
                continue
            group_roll = _first_weighted_roll(groups, lambda item: item.group_id == group.group_id)
            enemy_roll = _first_weighted_roll(choices, lambda item: item.enemy_id == variant.enemy_id)
            candidates[area.index] = (area, group.group_id, variant, EncounterRolls(group_roll, enemy_roll, 0))
            break
    return candidates


def _floor_distances(topology, goal_floors):
    incoming = defaultdict(set)
    for edge in topology.legacy_warps:
        if edge.active:
            incoming[edge.destination.floor_id].add(edge.source.floor_id)
    distances = dict.fromkeys(goal_floors, 0)
    frontier = deque(sorted(goal_floors))
    while frontier:
        floor = frontier.popleft()
        for origin in sorted(incoming[floor] - distances.keys()):
            distances[origin] = distances[floor] + 1
            frontier.append(origin)
    return distances


def plan_encounter_walk(coordinator, fresh, candidates):
    """Search current collision and active Warp boundaries without altering the replay session."""
    topology = coordinator.topology
    areas_by_floor = defaultdict(list)
    for area in coordinator.stack.encounter_runtime.encounter_areas:
        areas_by_floor[area.floor].append(area)
    distances = _floor_distances(topology, {row[0].floor for row in candidates.values()})
    origin = fresh.player_position
    if origin.floor_id not in distances:
        raise ValueError("no admitted encounter floor is reachable in the current Warp graph")
    exits = defaultdict(list)
    for edge in topology.legacy_warps:
        source, destination = edge.source, edge.destination
        floor = source.floor_id
        if (edge.active and floor in distances
                and distances.get(destination.floor_id) == distances[floor] - 1):
            exits[floor].append(source)
    goals = defaultdict(list)
    for area, *_ in candidates.values():
        goals[area.floor].append(area)

    def guide(position):
        floor, x, y = position.floor_id, position.x, position.y
        if distances[floor] > 0:
            return min(abs(x - exit.x) + abs(y - exit.y) for exit in exits[floor])
        return min(max(area.min_x - x, x - area.max_x, 0)
                   + max(area.min_y - y, y - area.max_y, 0) for area in goals[floor])

    @cache
    def legal_steps(position):
        steps = []
        for dx, dy in CARDINAL:
            command = MapPosition(position.floor_id, position.x + dx, position.y + dy)
            if not topology.is_valid_position(command):
                continue
            walk = coordinator.walk_one_cell_with_runtime_collision(
                replace(fresh, player_position=position), destination=command,
            )
            final = walk.session.player_position
            if walk.resolution.moved:
                steps.append((command, final, walk.resolution.encounter_suppressed))
        return tuple(steps)

    @cache
    def active(position):
        return active_encounter_area(
            areas_by_floor[position.floor_id], floor=position.floor_id, x=position.x, y=position.y,
        )

    # Collision still decides each edge. The remaining floor hops and a
    # distance estimate only prioritize the search toward an eligible exit.
    parents = {origin: None}
    queue = []
    serial = count()

    def enqueue(position, walked):
        estimate = guide(position)
        heappush(queue, (
            distances[position.floor_id], walked + estimate, estimate, next(serial), walked, position,
        ))

    enqueue(origin, 0)
    while queue:
        *_, walked, position = heappop(queue)
        area = active(position)
        if area is not None and area.index in candidates:
            for first, middle, first_warp in legal_steps(position):
                if first_warp or first != middle or active(middle) != area:
                    continue
                for second, end, second_warp in legal_steps(middle):
                    if second_warp or second != end or end == position or active(end) != area:
                        continue
                    path = []
                    cursor = position
                    while parents[cursor] is not None:
                        previous, command = parents[cursor]
                        path.append((command, cursor))
                        cursor = previous
                    return tuple(reversed(path)), (position, middle, end), candidates[area.index]
        distance = distances[position.floor_id]
        for command, final, _ in legal_steps(position):
            if final in parents:
                continue
            if final.floor_id != position.floor_id and distances.get(final.floor_id, distance) >= distance:
                continue
            parents[final] = (position, command)
            enqueue(final, walked + 1)
        if len(parents) > 30_000:
            reached = sorted({distances[cell.floor_id] for cell in parents})
            raise ValueError(f"starter route search exceeded 30000 positions; remaining floor-hop bands {reached}")
    raise ValueError(f"no collision-qualified encounter walk after searching {len(parents)} positions")


def train_captured(coordinator, session, *, owner, initial, new_slot, growth_rolls, allied=False, quest_reward=False):
    """Continue a reloaded owned actor without a health or EXP overlay."""
    stack = coordinator.stack
    exp = stack.exp_runtime
    captured = session.player_state.pets[new_slot]
    origin = session.player_position
    if quest_reward:
        from tools.pet_recovered25_quest_grant_candidate import REWARD_META
        assert allied and captured.template_id.value == 718 and captured.variant_id.value == 1479
        assert captured.state[REWARD_META]["source_initial_status_loaded"] is True
        assert captured.state[REWARD_META]["gate_admission_controlled"] is True
        assert (captured.state["level"], captured.state["hp"], captured.state["exp"]) == (1, 37, 0)
    else:
        assert (captured.state["level"], captured.state["hp"], captured.state["exp"]) == (1, 11, 0)
    def loyalty(current):
        return read_owned_pet_loyalty(current, slot=new_slot, owner=owner,
            effective_charm=current.player_state.character.fields["charm"],
            enemybase_runtime=stack.enemybase_runtime)

    initial_loyalty = loyalty(session)
    if allied:
        runtime = stack.petskill_runtime
        attack_ids = tuple(skill.template_id for skill in captured.skills
                           if runtime.skills[skill.template_id].function_name == NORMAL_ATTACK)
        assert len(attack_ids) == 1, ("source-born pet has no unique learned attack", attack_ids)
        attack_skill, = attack_ids
    reports = []
    wait = BattleCommand(BATTLE_COM_WAIT)
    rolls = OrdinaryAttackRolls(dodge_roll_1_10000=10000,
        critical_roll_1_10000=10000, damage_roll=0, minimum_damage_roll_0_1=1)
    for _ in range(8):
        before = session.player_state.pets[new_slot]
        player_before = session.player_state.character.fields
        group = stack.request_encounter_group(session, group_roll=100)
        assert (group.area_index, group.group_id) == (21, 89)
        ctx = coordinator.start_group_battle(session, group, entry_count_roll=1,
            selection_rolls=(0,), birth_rolls=(EnemyBirthRolls(1, (0, 0, 0, 0), growth_rolls),),
            **({"allied_pet_slots": (new_slot.value,)} if allied else {"ride_pet_slot": new_slot.value}))
        spawn, = ctx.spawned_enemies
        enemy = spawn.participant
        assert (spawn.variant.enemy_id, spawn.birth.level) == (120, 3)
        assert enemy.hp == enemy.max_hp
        if allied:
            assert ctx.battle.ride_pet is None
            active, = ctx.battle.allied_pets
            assert active.source_pet_slot == new_slot.value and active.hp == before.state["hp"]
        else:
            assert ctx.battle.ride_pet.hp == before.state["hp"]
        reward = stack.enemy_exp_runtime.spawn_reward(spawn)
        assert reward == enemy.reward_exp
        eid = enemy.participant_id
        slots = {"player": 0, eid: 10}
        if allied:
            slots[active.participant_id] = 5
        ctx = coordinator.begin_persistent_group_battle(ctx, slots=slots)
        profiles = {
            "player": BattleCombatProfile(ctx.battle.player.quick, 0, 0, 0, 0, 0),
            eid: BattleCombatProfile(enemy.quick, 0, *(getattr(spawn.template, k) for k in ("earth", "water", "fire", "wind"))),
        }
        if allied:
            actor = active.participant_id
            profiles[actor] = BattleCombatProfile(active.quick, 0, *(before.state[k] for k in ("earth", "water", "fire", "wind")))
        else:
            actor = "player"
        losses = []
        for _ in range(enemy.hp):
            if allied:
                resolved_actor, command = resolve_owned_basic_skill(ctx, pet_slot=new_slot,
                    skill_id=attack_skill, runtime=runtime, enemy_id=eid)
                assert resolved_actor == actor
                commands = {"player": wait, actor: command, eid: wait}
            else:
                commands = {"player": BattleCommand(BATTLE_COM_ATTACK, command2=10), eid: wait}
            ctx, result = coordinator.resolve_persistent_attack_wait_round(ctx,
                commands=commands, initiative_random_subtracts=dict.fromkeys(profiles, 0), profiles=profiles,
                attack_rolls={actor: rolls}, defense_profile="newpower_70pct")
            prior_hp = result.before.hp_by_participant_id[eid]
            next_hp = result.after.hp_by_participant_id[eid]
            assert prior_hp > next_hp
            losses.append(prior_hp - next_hp)
            if result.after.result == "victory":
                break
        assert result.after.result == "victory" and sum(losses) == enemy.hp
        award = result.after.pending_exp_by_participant_id[f"pet:{new_slot.value}"]
        assert award == (reward if allied else reward * 60 // 100) and award > 0
        kill_delta = 0
        if allied:
            assert result.after.pending_exp_by_participant_id["player"] == 0
            kill_delta = result.after.pending_pet_variable_ai_by_participant_id[actor]
            assert kill_delta == (20 if enemy.level > before.state["level"] else 1)
        level = before.state["level"]
        remainder = before.state["exp"] + award
        while remainder >= exp.threshold(level):
            remainder -= exp.threshold(level)
            level += 1
        gains = level - before.state["level"]
        rank_roll = RANK_ROLL_RANGES[before.growth.pet_rank][0]
        session = coordinator.settle_persistent_group_battle_with_recovered25_exp(ctx,
            pet_level_growth_rolls_by_slot={new_slot.value: tuple(
                PetLevelGrowthRolls(growth_rolls, rank_roll) for _ in range(gains))})
        pet = session.player_state.pets[new_slot]
        assert (pet.state["level"], pet.state["exp"], pet.state["max_exp"]) == (
            level, remainder, exp.threshold(level))
        assert (pet.variant_id, pet.template_id, pet.skills) == (captured.variant_id, captured.template_id, captured.skills)
        assert (pet.growth.pet_rank, pet.growth.alloc_point) == (captured.growth.pet_rank, captured.growth.alloc_point)
        assert pet.state[META] == captured.state[META]
        if quest_reward:
            assert pet.state[REWARD_META] == captured.state[REWARD_META]
        else:
            assert pet.state[CAPTURE_LOYALTY] == captured.state[CAPTURE_LOYALTY]
        assert pet.growth.variable_ai == min(10000, before.growth.variable_ai + kill_delta + 500 * gains)
        if gains:
            assert all(getattr(pet.growth, k) > getattr(before.growth, k) for k in (
                "internal_vital", "internal_strength", "internal_toughness", "internal_dexterity"))
        assert session.player_state.pets[PetSlot(0)] == initial
        assert session.player_position == origin
        player_after = session.player_state.character.fields
        assert player_after["level"] >= player_before["level"]
        assert player_after["free_stat_points"] >= player_before["free_stat_points"]
        reports.append(dict(player_level=player_after["level"], player_exp=player_after["exp"],
            player_charm=player_after["charm"], player_free_stat_points=player_after["free_stat_points"],
            player_duel_point_like_state=player_after["duel_point_like_state"],
            enemy_variant=120, enemy_level=3, full_hp=enemy.hp,
            actual_round_losses=losses, reward=reward, pet_award=award,
            level=level, exp=remainder, next_threshold=exp.threshold(level), levels_gained=gains))
        if allied:
            assert session.player_state.character.fields == player_before
            reports[-1].update(kill_variable_ai_delta=kill_delta, level_variable_ai_delta=500 * gains,
                               learned_attack_skill=attack_skill, player_exp_award=0)
        if gains:
            break
    assert reports[-1]["levels_gained"] > 0
    save_name = "quest-reward-trained" if quest_reward else "fresh-captured-trained"
    coordinator.save_game(save_name, session)
    resumed = coordinator.continue_game(save_name)
    assert resumed == session and loyalty(resumed) == loyalty(session)
    assert resumed.player_state.pets[PetSlot(0)] == initial
    report = dict(schema="stoneage.pet.recovered25.fresh_captured_training.r1",
        capture_slot=new_slot.value, capture_variant=captured.variant_id.value,
        capture_template=captured.template_id.value, initial_hp=captured.state["hp"],
        initial_level=1, initial_exp=0, initial_loyalty=initial_loyalty,
        battles=reports, final_level=pet.state["level"], final_exp=pet.state["exp"],
        final_hp=pet.state["hp"], final_max_hp=pet.state["max_hp"],
        final_variable_ai=pet.growth.variable_ai, refreshed_loyalty=loyalty(resumed),
        rank_base_skill_owner_preserved=True, starter_unchanged=True, both_pets_save_reload=True,
        arrival_position_preserved=True, manual_hp_exp_override=False,
        controlled_rolls_and_profiles=True, ride_eligibility_not_verified=True,
        direct_training_encounter_request=True, stable_encounter_admission=False,
        native_client_execution=False, historical_official_deployment_verified=False,
        original_assets_published=False, official_closures=0, npc_locked=True)
    if allied:
        report.pop("ride_eligibility_not_verified")
        report.update(schema="stoneage.pet.recovered25.fresh_captured_allied_training.r1",
                      ordinary_allied_combat=True, mounted=False, learned_skill_from_birth=True,
                      source_element_profile=True)
    if quest_reward:
        report.update(schema="stoneage.pet.recovered25.quest_reward_allied_training.r1",
                      reward_slot=report.pop("capture_slot"),
                      reward_variant=report.pop("capture_variant"),
                      reward_template=report.pop("capture_template"),
                      source_status_reward_grant=True, controlled_quest_gate=True,
                      reward_metadata_preserved=True, full_quest_completion_verified=False,
                      actual_quest_location_verified=False)
    return report


def run(archive, exe, client_map, client_adrn, *, capture=False, combat_capture=False, training=False, allied_training=False, quest_reward_training=False, follow_source_route=False, follow_source_warp=False, follow_source_continuous=False):
    if sum((follow_source_route, follow_source_warp, follow_source_continuous)) > 1 or ((follow_source_route or follow_source_warp or follow_source_continuous) and (capture or combat_capture or training or allied_training or quest_reward_training)):
        raise ValueError('choose one replay mode')
    if allied_training:
        training = True
    if training:
        combat_capture = True
    if (capture and combat_capture) or (quest_reward_training and (capture or combat_capture or training or allied_training)):
        raise ValueError('choose one replay mode')
    verified_grant_evidence()
    masters = SourceStarterMasters.load(archive, exe,
        additional_status_templates=(718,) if quest_reward_training else ())
    profile = load_runtime_bootstrap_file(ROOT / ".shared-governance/game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    data = exe.parent / "data"
    owner = {"index": 1, "key": "fresh-local-owner", "name": "fresh-local-player"}
    growth_rolls = (0, 1, 2, 3, 0, 1, 2, 3, 0, 1)

    def player(_):
        return PersistentPlayerState(character=PlayerState(MappingProxyType({
            "name": owner["name"], "level": 1, "exp": 0, "max_exp": masters.exp.threshold(1),
            "hp": 40, "max_hp": 40, "attack": 10, "defense": 10, "quick": 10, "mp": 0, "max_mp": 0,
            "transmigrations": 0, "charm": 50,
            # Explicit local test-character state, not a historical new-game stat claim.
            "free_stat_points": 0, "duel_point_like_state": 0,
        })))

    starter = OwnedStarterPlayerFactory(
        masters, Recovered25StarterSelection(), player,
        lambda _: EnemyBirthRolls(1, (0, 0, 0, 0), growth_rolls), lambda _: dict(owner),
    )
    stack = Recovered25LocalRuntimeStack.from_verified_bundle(
        profile=profile, player_state_factory=starter, client_dat_dir=client_map, client_adrn_path=client_adrn,
        npc_dir=data / "npc", setup=exe.parent / "setup.cf", server_map_root=data / "map",
        mapset_path=data / "map/mapset.txt", server_data_dir=data, server_exe=exe,
    )
    stack = _add_materializable_encounters(stack, data)
    with TemporaryDirectory() as directory:
        coordinator = LocalRuntimeSessionCoordinator(stack, LocalFilesystemPersistenceStore(Path(directory)))
        session = coordinator.new_game(1)
        slot = PetSlot(0)
        initial = session.player_state.pets[slot]
        candidates = _encounter_candidates(stack)
        print(f"Planning from the fresh session with {len(candidates)} single-floor source candidates", file=sys.stderr, flush=True)
        path, trigger_steps, (area, group, variant, rolls) = plan_encounter_walk(coordinator, session, candidates)
        print(f"Replaying {len(path)} approach steps before the encounter rolls", file=sys.stderr, flush=True)

        if follow_source_continuous:
            from tools.pet_recovered25_source_map_continuous_follow import exercise
            return exercise(coordinator, session, owner, masters.templates, path)
        if follow_source_warp:
            from tools.pet_recovered25_source_map_active_warp import exercise
            return exercise(coordinator, session, owner, masters.templates, path)
        warps = 0
        collision_kinds = set()
        for command, expected in path:
            step = coordinator.walk_one_cell_with_runtime_collision_and_encounter_frequency(
                session, destination=command, frequency_roll=ROLL_MODULUS - 1, encounter_rolls=rolls,
            )
            assert step.walk.resolution.moved and step.walk.session.player_position == expected
            assert step.group_encounter is None and step.encounter is None
            warps += int(session.player_position.floor_id != expected.floor_id)
            collision_kinds.add(step.walk.collision_provider_kind)
            session = step.walk.session
        assert warps > 0 and session.player_position == trigger_steps[0]
        if follow_source_route:
            from tools.pet_recovered25_source_map_follow_loop import exercise
            return exercise(coordinator,session,owner,masters.templates,len(path),warps)
        session, request = _walk_to_ordinary_encounter(
            coordinator, session, trigger_steps, rolls, area, group, variant.enemy_id, variant.choose_level(0),
        )
        assert session.player_state.pets[slot] == initial
        coordinator.save_game("walk-arrival", session)
        assert coordinator.continue_game("walk-arrival") == session
        if quest_reward_training:
            from tools.pet_recovered25_quest_grant_candidate import apply_candidate, LITERAL
            # The gate is supplied explicitly in a controlled training fixture;
            # this location is NOT the natural quest reward NPC or its event.
            before = session
            session, reward = apply_candidate(session, masters=masters, literal=LITERAL,
                owner=owner, gate_admitted=True, source_status_aware=True,
                roll_factory=lambda _: EnemyBirthRolls(1,(0,0,0,0),(2,)*10))
            assert reward.slot == PetSlot(1) and session.player_state.pets[slot] == initial
            assert session.player_position == before.player_position and session.world_flags == before.world_flags
            assert session.player_state.inventory == before.player_state.inventory
            coordinator.save_game("quest-reward-before-training", session)
            reloaded = coordinator.continue_game("quest-reward-before-training")
            assert reloaded == session
            return train_captured(coordinator, reloaded, owner=owner, initial=initial,
                new_slot=reward.slot, growth_rolls=growth_rolls, allied=True, quest_reward=True)

        battle = coordinator.start_group_battle(
            session, request, entry_count_roll=1, selection_rolls=(rolls.enemy_roll,) * 100,
            birth_rolls=(EnemyBirthRolls(0, (0, 0, 0, 0), growth_rolls),), allied_pet_slots=(slot.value,),
        )
        spawn, = battle.spawned_enemies
        ally, = battle.battle.allied_pets
        assert (spawn.variant.enemy_id, spawn.participant.level) == (variant.enemy_id, variant.choose_level(0))
        assert ally.source_template_id == initial.template_id.value and initial.state[META]["owner_key"] == owner["key"]
        eid, pid = spawn.participant.participant_id, ally.participant_id
        if capture or combat_capture:
            assert (area.index, group, variant.enemy_id, spawn.template.tempno) == (21, 88, 119, 113)
            assert stack.capture_items.slots_for_capture(113, {}) == ()
        if capture:
            # Preserve the earlier controlled injury regression.
            battle = replace(battle, battle=replace(
                battle.battle, enemies=(replace(battle.battle.enemies[0], hp=1),),
            ))
        battle = coordinator.begin_persistent_group_battle(battle, slots={"player": 0, pid: 5, eid: 10})
        runtime = stack.petskill_runtime
        guard, = (skill.template_id for skill in initial.skills
                  if runtime.skills[skill.template_id].function_name == NORMAL_GUARD)
        actor, command = resolve_owned_basic_skill(battle, pet_slot=slot, skill_id=guard, runtime=runtime)
        wait = BattleCommand(BATTLE_COM_WAIT)
        actors = ("player", pid, eid)
        after, _ = coordinator.resolve_persistent_attack_wait_round(
            battle, commands={"player": wait, pid: command, eid: wait},
            profiles={name: BattleCombatProfile(10, 0, 0, 0, 0, 0) for name in actors},
            initiative_random_subtracts=dict.fromkeys(actors, 0), attack_rolls={}, defense_profile="newpower_70pct",
        )
        assert actor == pid and command.command1 == BATTLE_COM_GUARD
        assert after.persistent_battle_state.last_commands[pid] == command
        if capture or combat_capture:
            profiles = {name: BattleCombatProfile(10, 0, 0, 0, 0, 0) for name in actors}
            capture_charm = 100
            if combat_capture:
                enemy = spawn.participant
                full_hp = enemy.hp
                assert full_hp == enemy.max_hp == after.persistent_battle_state.hp_by_participant_id[eid]
                elements = ("earth", "water", "fire", "wind")
                profiles = {
                    "player": BattleCombatProfile(session.player_state.character.fields["quick"], 0, 0, 0, 0, 0),
                    pid: BattleCombatProfile(ally.quick, 0, *(initial.state[key] for key in elements)),
                    eid: BattleCombatProfile(enemy.quick, 0, *(getattr(spawn.template, key) for key in elements)),
                }
                capture_charm = session.player_state.character.fields["charm"]
                attack, = (skill.template_id for skill in initial.skills
                           if runtime.skills[skill.template_id].function_name == NORMAL_ATTACK)
                actor, attack_command = resolve_owned_basic_skill(
                    after, pet_slot=slot, skill_id=attack, runtime=runtime, enemy_id=eid,
                )
                assert actor == pid
                after, damage_result = coordinator.resolve_persistent_attack_wait_round(
                    after, commands={"player": wait, pid: attack_command, eid: wait},
                    profiles=profiles, initiative_random_subtracts=dict.fromkeys(actors, 0),
                    attack_rolls={pid: OrdinaryAttackRolls(
                        dodge_roll_1_10000=10000, critical_roll_1_10000=10000, damage_roll=0,
                        guard_roll_1_100=1, minimum_damage_roll_0_1=1,
                    )}, defense_profile="newpower_70pct",
                )
                live_hp = after.persistent_battle_state.hp_by_participant_id[eid]
                assert 0 < live_hp < full_hp
                assert damage_result.before.hp_by_participant_id[eid] == full_hp
                assert damage_result.after.last_commands[pid] == attack_command
            # Same session and battle, no relocation, roster reset or second
            # encounter request. Keep the starter in the active allied slot.
            birth = spawn.birth
            inputs = {eid: dict(
                unchanged_birth_state=True, mp=0, max_mp=0, rename_flag=0,
                free_name="", skills=tuple(PetSkill(i, MappingProxyType({})) for i in birth.skill_ids),
                status_counters=dict.fromkeys(("poison", "paralysis", "sleep", "stone", "drunk", "confusion"), 0),
            )}
            assert tuple(session.player_state.pets) == (slot,)
            def attempt(context, roll):
                return resolve_capture_round_with_loyalty(
                    coordinator, context, owner=owner, effective_charm=50,
                    spawn_capture_inputs_by_target_id=inputs,
                    commands={"player": BattleCommand(BATTLE_COM_CAPTURE, command2=10), pid: wait, eid: wait},
                    initiative_random_subtracts=dict.fromkeys(actors, 0),
                    profiles=profiles, attack_rolls={}, defense_profile="newpower_70pct",
                    capture_context=OrdinaryCaptureContext(
                        attacker_charm=capture_charm, occupied_pet_slots=(slot.value,),
                    ),
                    capture_rolls=OrdinaryCaptureRolls(capture_roll_1_100=roll),
                )
            if combat_capture:
                after, failure = attempt(after, 100)
                failed_event, = (event for event in failure.round.events if event.capture_resolution is not None)
                assert not failed_event.capture_resolution.success
                assert failed_event.capture_resolution.failure_reason == "capture_roll_failed"
                assert failed_event.target_hp_before == failed_event.target_hp_after == live_hp
                assert decode_persistent_state(after.working_persistent_state_payload).pets == {slot: initial}
                assert after.persistent_battle_state.hp_by_participant_id[eid] == live_hp
            captured, result = attempt(after, 1)
            if combat_capture:
                capture_event, = (event for event in result.round.events if event.capture_resolution is not None)
                assert capture_event.capture_resolution.success
                assert capture_event.target_hp_before == capture_event.target_hp_after == live_hp
                assert capture_event.capture_resolution.assigned_pet_slot == 1
                assert capture_event.capture_resolution.displayed_probability == failed_event.capture_resolution.displayed_probability
            assert result.after.result == "victory"
            settled = coordinator.settle_persistent_group_battle_without_level_crossing(captured)
            new_slot = PetSlot(1)
            assert set(settled.player_state.pets) == {slot, new_slot}
            assert settled.player_state.pets[slot] == initial
            pet = settled.player_state.pets[new_slot]
            assert (pet.variant_id.value, pet.template_id.value) == (119, 113)
            assert (pet.state["level"], pet.state["exp"], pet.state["max_exp"]) == (1, 0, masters.exp.threshold(1))
            assert (pet.growth.pet_rank, pet.growth.alloc_point) == (birth.pet_rank, birth.alloc_point)
            assert pet.state[META]["owner_key"] == owner["key"]
            assert pet.state[META]["owner_name"] == owner["name"]
            assert CAPTURE_LOYALTY in pet.state
            assert tuple(skill.template_id for skill in pet.skills) == tuple(birth.skill_ids)
            assert settled.player_position == session.player_position
            coordinator.save_game("fresh-walk-captured", settled)
            resumed = coordinator.continue_game("fresh-walk-captured")
            assert resumed == settled
            assert tuple(session.player_state.pets) == (slot,)
            if combat_capture:
                assert pet.state["hp"] == live_hp and pet.state["max_hp"] == full_hp
                assert resumed.player_state.pets[new_slot].state["hp"] == live_hp
                if training:
                    return train_captured(coordinator, resumed, owner=owner, initial=initial,
                        new_slot=new_slot, growth_rolls=growth_rolls, allied=allied_training)
                return {
                    "schema": "stoneage.pet.recovered25.fresh_starter_combat_capture.r1",
                    "approach_steps": len(path), "ordinary_classic_warps": warps,
                    "floor": area.floor, "encounter_area": area.index, "encounter_group": group,
                    "starter_template": initial.template_id.value, "capture_variant": pet.variant_id.value,
                    "capture_template": pet.template_id.value, "capture_level": pet.state["level"],
                    "learned_attack_skill": attack, "target_full_hp": full_hp,
                    "actual_round_damage": full_hp - live_hp, "target_capture_hp": live_hp,
                    "saved_captured_hp": pet.state["hp"], "capture_probability": capture_event.capture_resolution.displayed_probability,
                    "failed_roll": 100, "successful_roll": 1, "failed_capture_roster_unchanged": True,
                    "capture_charm_from_local_character": capture_charm, "controlled_effective_charm": 50,
                    "capture_fixed_ai": pet.state[CAPTURE_LOYALTY]["fixed_ai"],
                    "capture_variable_ai": pet.growth.variable_ai,
                    "capture_slot": new_slot.value, "roster_slots": sorted(s.value for s in resumed.player_state.pets),
                    "starter_unchanged": True, "both_pets_save_reload": True, "arrival_position_preserved": True,
                    "birth_and_skill_identity_preserved": True, "owner_bound": True,
                    "manual_target_hp_override": False, "placement_override_in_replay": False,
                    "controlled_rolls": True, "controlled_profiles_and_local_player_fields": True,
                    "stable_encounter_admission": False, "native_client_execution": False,
                    "historical_official_deployment_verified": False, "original_assets_published": False,
                    "official_closures": 0, "npc_locked": True,
                }
            return {
                "schema": "stoneage.pet.recovered25.fresh_starter_walk_capture.r1",
                "fresh_hometown_ordinal": 1, "starter_template": initial.template_id.value,
                "approach_steps": len(path), "ordinary_classic_warps": warps,
                "encounter_area": area.index, "encounter_group": group, "floor": area.floor,
                "capture_variant": pet.variant_id.value, "capture_template": pet.template_id.value,
                "capture_level": pet.state["level"], "capture_slot": new_slot.value,
                "roster_slots": sorted(s.value for s in resumed.player_state.pets),
                "capture_fixed_ai": pet.state[CAPTURE_LOYALTY]["fixed_ai"],
                "capture_variable_ai": pet.growth.variable_ai,
                "starter_unchanged": True, "guard_then_capture_same_battle": True,
                "capture_birth_identity_preserved": True, "source_skill_identity_preserved": True,
                "owner_bound": True, "both_pets_save_reload": True, "arrival_position_preserved": True,
                "placement_override_in_replay": False, "controlled_rolls": True,
                "controlled_target_hp": 1, "controlled_capture_charm": 100,
                "controlled_effective_charm": 50, "controlled_local_player_fields": True,
                "stable_encounter_admission": False, "native_client_execution": False,
                "historical_official_deployment_verified": False,
                "original_assets_published": False, "official_closures": 0, "npc_locked": True,
            }

    return {
        "schema": "stoneage.pet.recovered25.fresh_starter_walk_encounter.r1",
        "fresh_hometown_ordinal": 1, "starter_template": initial.template_id.value,
        "approach_steps": len(path), "ordinary_classic_warps": warps,
        "walk_collision_providers": sorted(collision_kinds),
        "materializable_source_floor": area.floor, "encounter_area": area.index, "encounter_group": group,
        "stable_encounter_admission": False,
        "spawn_variant": variant.enemy_id, "spawn_level": spawn.participant.level,
        "miss_then_hit": True, "controlled_rolls": True, "controlled_local_player_fields": True,
        "owned_pet_entered_battle": True, "owned_learned_guard_executed": True,
        "arrival_save_reload": True, "placement_override_in_replay": False,
        "native_client_execution": False, "historical_official_deployment_verified": False,
        "original_assets_published": False, "official_closures": 0, "npc_locked": True,
    }


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--client-map", type=Path, required=True)
    parser.add_argument("--client-adrn", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--capture", action="store_true")
    mode.add_argument("--combat-capture", action="store_true")
    mode.add_argument("--training", action="store_true")
    mode.add_argument("--allied-training", action="store_true")
    mode.add_argument("--quest-reward-training", action="store_true")
    mode.add_argument("--follow-source-route", action="store_true")
    mode.add_argument("--follow-source-warp", action="store_true")
    mode.add_argument("--follow-source-continuous", action="store_true")
    args = parser.parse_args()
    print(json.dumps(run(args.archive, args.exe, args.client_map, args.client_adrn,
                         capture=args.capture, combat_capture=args.combat_capture, training=args.training,
                         allied_training=args.allied_training, quest_reward_training=args.quest_reward_training,
                         follow_source_route=args.follow_source_route, follow_source_warp=args.follow_source_warp, follow_source_continuous=args.follow_source_continuous), sort_keys=True))
