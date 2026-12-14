"""Source-backed PET application loop, with controlled commands and rolls.

Source data stay transient; emit only aggregate results. No assertion of
official deployment, native eligibility field identities or native execution.
"""
from __future__ import annotations

import argparse
from tempfile import TemporaryDirectory
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType

from tools.pet_application_facade import PetApplicationFacade, PetEncounterEntryInputs
from tools.pet_source_visual_bridge import load_atlas, visual_roster, motion_options, owner_local_motion_check
from tools.pet_same_bundle_sprites import SameBundleSprites
from tools.pet_same_bundle_roster_preview import SameBundleRosterPreview
from tools.pet_indexed_framebuffer_preview import PreviewPolicy,grayscale_table,FramebufferPlayback
from tools.stoneage_pet_presentation_events import roster_snapshot, presentation_transition
from tools.pet_default_entry_runtime import PetEntryObservation, EntryRecordObservation
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_recovered25_local_runtime_stack_smoke import (
    _player_state, _battle_ready_player_state, _first_weighted_roll,
    _find_ordinary_walk_route,
)
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState, load_runtime_bootstrap_file
from tools.stoneage_local_runtime_session_coordinator import (
    LocalRuntimeSessionCoordinator,
)
from tools.stoneage_singleplayer_domain import (
    EncounterRolls, MapPosition, PetSlot, PersistentPlayerState, PlayerState,
)
from tools.stoneage_singleplayer_persistence import encode_persistent_state
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_encounter_frequency_model import EncounterFrequencyState
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls, build_ordinary_spawn_capture
from tools.stoneage_encounter_frequency_model import ROLL_MODULUS
from tools.stoneage_battle_round_model import (
    BATTLE_COM_ATTACK, BATTLE_COM_CAPTURE, BATTLE_COM_WAIT,
    BattleCommand, BattleCombatProfile, OrdinaryAttackRolls,
    OrdinaryCaptureContext, OrdinaryCaptureRolls,
)
from tools.stoneage_pet_growth_model import PetLevelGrowthRolls, RANK_ROLL_RANGES


def select_route(profile, stack, coordinator, player, birth_roll):
    """Reuse the existing route finder; admit one ordinary implicit-EXP target."""
    adapter = stack.encounter_runtime
    for area in adapter.encounter_areas:
        if area.index in adapter.specimen_defect_area_indices:
            continue
        try:
            groups = tuple((g, int(w)) for g,w in
                area.resolved_group_choices(adapter.groups, ()) if int(w)>0)
        except (KeyError, ValueError):
            continue
        if not groups:
            continue
        session = LocalRuntimeSessionState(
            contract_id=profile.contract_id, world_profile=profile.runtime_world_profile,
            hometown_ordinal=1, player_position=MapPosition(area.floor,area.min_x,area.min_y),
            player_state=player, world_flags=frozenset({"pet-app-source-witness"}))
        route = _find_ordinary_walk_route(coordinator,session,area,adapter.encounter_areas)
        if route is None:
            continue
        for group,_ in groups:
            group_roll = _first_weighted_roll(groups,lambda g:g.group_id==group.group_id)
            try:
                choices = group.resolved_enemy_choices(adapter.enemies)
            except (KeyError, ValueError):
                continue
            slots = tuple((int(i),int(w)) for i,w in group.enemy_slots
                          if int(i) in adapter.enemies and int(w)>0)
            for variant_id,_ in slots:
                v = adapter.enemies[variant_id]
                t = stack.enemybase_runtime.templates.get(int(v.tempno))
                if (not v.capturable or t is None or t.capture_default is None
                        or not t.name or not t.skill_ids or v.exp_override != -1
                        or v.duel_point > 0 or stack.petskill_runtime.unresolved_skill_ids(t.skill_ids)
                        or not 1 <= v.choose_level(0) <= int(player.character.fields["level"])+5):
                    continue
                if (stack.capture_items is not None
                        and v.tempno in stack.capture_items.required_by_template_id):
                    continue
                selection = _first_weighted_roll(slots,lambda i:i==variant_id)
                enemy_roll = _first_weighted_roll(choices,lambda x:x.enemy_id==variant_id)
                if selection is None or enemy_roll is None:
                    continue
                end = replace(session,player_position=route[2])
                try:
                    request=stack.request_encounter_group(end,group_roll=group_roll)
                    if request is None or request.group_id!=group.group_id:
                        continue
                    ctx=coordinator.start_group_battle(end,request,entry_count_roll=1,
                        selection_rolls=(selection,)*100,birth_rolls=(birth_roll,))
                except (KeyError,ValueError):
                    continue
                if len(ctx.spawned_enemies)!=1:
                    continue
                spawn=ctx.spawned_enemies[0]
                if (spawn.variant.enemy_id!=variant_id or not spawn.participant.capturable
                        or not spawn.participant.name or spawn.participant.hp<=0
                        or not spawn.participant.reward_exp or spawn.participant.reward_exp<=0):
                    continue
                return (replace(session,player_position=route[0]),route,area,
                        EncounterRolls(group_roll,enemy_roll,0),selection,spawn)
    raise ValueError("no qualified bounded source encounter")


def enter(app,session,route,area,rolls,selection,birth_roll,expected,pet=None):
    assert session.player_position==route[0]
    miss=app.move_with_pet_encounter(session,destination=route[1],
        frequency_roll=ROLL_MODULUS-1,encounter_rolls=rolls)
    assert miss.battle is None and miss.movement.frequency is not None
    assert not miss.movement.frequency.roll_hit
    assert miss.session.player_position==route[1]
    inputs=PetEncounterEntryInputs(1,(selection,)*100,(birth_roll,),0,(15,),
        None if pet is None else 5,
        observation=None if pet is None else PetEntryObservation(pet,1,False,2),
        record=None if pet is None else EntryRecordObservation(0,1,0))
    hit=app.move_with_pet_encounter(miss.session,destination=route[2],
        frequency_roll=0,encounter_rolls=rolls,entry=inputs)
    assert hit.battle is not None and hit.movement.frequency.encounter_triggered
    assert hit.movement.frequency.before==miss.movement.frequency.after
    assert hit.movement.frequency.after.current==area.probability_min
    assert hit.session.player_position==route[2]
    assert hit.movement.group_encounter.area_index==area.index
    ctx=hit.battle.context
    spawn,=ctx.spawned_enemies
    assert ctx.origin_position==route[2]
    assert spawn.variant.enemy_id==expected.variant.enemy_id
    assert spawn.participant.level==expected.participant.level
    assert spawn.birth==expected.birth
    assert hit.battle.decision.reason==("unselected" if pet is None else "admitted")
    return ctx


def run(profile,stack,save_root,atlas,atlas_data,motion_index,private_motion_dir=None,same_bundle=None,desktop_preview_check=False,missing_compatible_dir=None):
    def reopen():
        return LocalRuntimeSessionCoordinator(stack=stack,persistence=LocalFilesystemPersistenceStore(save_root))
    coordinator=reopen()
    app=PetApplicationFacade(coordinator)
    fields=dict(_battle_ready_player_state().character.fields)
    fields["max_exp"]=stack.exp_runtime.threshold(fields["level"])
    player=PersistentPlayerState(character=PlayerState(MappingProxyType(fields)))
    birth_roll=EnemyBirthRolls(0,(0,0,0,0),(0,1,2,3,0,1,2,3,0,1))
    session,route,area,rolls,selection,expected=select_route(
        profile,stack,coordinator,player,birth_roll)
    context=enter(app,session,route,area,rolls,selection,birth_roll,expected)
    spawn,=context.spawned_enemies
    target=spawn.participant
    eid=target.participant_id
    profiles={"player":BattleCombatProfile(100,0,0,0,0,0),
              eid:BattleCombatProfile(max(0,target.quick-20),0,
                  spawn.birth.earth,spawn.birth.water,spawn.birth.fire,spawn.birth.wind)}
    skills=stack.petskill_runtime.capture_skill_views(spawn.birth.skill_ids)
    calls=[]
    def factory(current,slot):
        calls.append(slot)
        return build_ordinary_spawn_capture(spawn,current,slot,unchanged_birth_state=True,
            mp=0,max_mp=0,rename_flag=0,free_name="",skills=skills,
            status_counters=dict.fromkeys(("poison","paralysis","sleep","stone","drunk","confusion"),0))
    def attempt(roll):
        return coordinator.resolve_persistent_capture_round(context,
            commands={"player":BattleCommand(BATTLE_COM_CAPTURE,command2=15),
                      eid:BattleCommand(BATTLE_COM_WAIT)},
            initiative_random_subtracts={"player":0,eid:0},profiles=profiles,
            attack_rolls={},defense_profile="newpower_70pct",tie_break_order=("player",eid),
            capture_context=OrdinaryCaptureContext(attacker_charm=100,
                temporary_capture_modifier=2*target.hp+10000,occupied_pet_slots=()),
            capture_rolls=OrdinaryCaptureRolls(roll),captured_pet_factory=factory)
    attempt(100)
    assert not calls
    captured,result=attempt(1)
    assert calls==[0] and result.after.pending_exp_by_participant_id["player"]==0
    empty_view=roster_snapshot(session.player_state)
    settled=coordinator.settle_persistent_group_battle_without_level_crossing(captured)
    capture_view=presentation_transition(empty_view,settled.player_state,phase="capture_settled",result=result)
    assert [(r["slot"],r["kind"]) for r in capture_view["changes"]]==[(0,"slot_added")]
    assert capture_view["native_action_code"] is None and not capture_view["native_action_mapping_verified"]
    slot=PetSlot(0)
    pet=settled.player_state.pets[slot]
    assert pet.skills==skills and pet.growth.alloc_point==spawn.birth.alloc_point
    assert pet.growth.pet_rank==spawn.birth.pet_rank
    assert pet.state["max_exp"]==stack.exp_runtime.threshold(target.level)
    templates=stack.enemybase_runtime.templates
    captured_visual,=visual_roster(atlas,atlas_data,settled.player_state,templates)
    ref=captured_visual["reference"]
    assert ref["graphic_id"]==pet.state["graphic_id"]==templates[pet.template_id.value].graphic_id
    assert ref["status"]=="CROSS_CARRIER_CANDIDATES" and ref["candidates"]
    assert not captured_visual["default"]
    options=motion_options(ref,motion_index)
    assert options and ref["selected_resource"] is None
    local_sprite=same_bundle.inspect(ref["graphic_id"]) if same_bundle is not None else None
    # The app command consumes explicit native observations; it does not infer
    # raw battle-work/flag8 from recovered template or visible battle status.
    selected=app.select_default_pet(settled,slot=slot,battle_work0=0,
        actor=pet,flag8=False)
    assert selected.accepted and selected.reason=="selected"
    assert settled.player_state.default_pet_slot is None
    assert selected.session.player_state.default_pet_slot==slot
    settled=selected.session
    # A single logical save slot is replaced later, not appended per victory.
    app.save_game("source-pet",settled)
    files=list(save_root.iterdir())
    assert len(files)==1 and files[0].name.endswith(".save.json")
    save_file=files[0]
    captured_bytes=save_file.read_bytes()
    assert captured_bytes
    coordinator=reopen()
    app=PetApplicationFacade(coordinator)
    current=app.continue_game("source-pet")
    assert coordinator.encounter_frequency==EncounterFrequencyState()
    assert encode_persistent_state(current.player_state)==encode_persistent_state(settled.player_state)
    assert current.player_position==settled.player_position and current.world_flags==settled.world_flags
    assert current.player_state.pets[slot]==pet
    assert current.player_state.default_pet_slot==slot
    selected_visual,=visual_roster(atlas,atlas_data,current.player_state,templates)
    assert selected_visual["default"] and selected_visual["reference"]==ref
    training_start_view=roster_snapshot(current.player_state)
    reward=target.reward_exp
    battle_count=(pet.state["max_exp"]+reward-1)//reward
    assert 1<=battle_count<=100
    expected_level=target.level
    expected_exp=battle_count*reward
    while expected_exp>=stack.exp_runtime.threshold(expected_level):
        expected_exp-=stack.exp_runtime.threshold(expected_level)
        expected_level+=1
    growth=PetLevelGrowthRolls((0,1,2,3,0,1,2,3,0,1),
        RANK_ROLL_RANGES[pet.growth.pet_rank][0])
    attack=OrdinaryAttackRolls(critical_roll_1_10000=10000,dodge_roll_1_10000=10000,
        damage_roll=0,minimum_damage_roll_0_1=1)
    attack_handoffs=0
    reviewed_round=None
    for number in range(1,battle_count+1):
        route=route[::-1]
        actor=current.player_state.pets[slot]
        before=encode_persistent_state(current.player_state)
        ctx=enter(app,current,route,area,rolls,selection,birth_roll,expected,actor)
        ally,=ctx.battle.allied_pets
        assert ally.source_pet_slot==0 and ally.source_template_id==target.source_template_id
        assert ally.hp==actor.state["hp"] and ally.attack==actor.state["attack"]
        pid=ally.participant_id
        enemy,=ctx.battle.enemies
        eid=enemy.participant_id
        assert enemy.reward_exp==reward
        battle_profiles={"player":profiles["player"],pid:profiles[target.participant_id],
                         eid:profiles[target.participant_id]}
        for _ in range(enemy.hp):
            previous_context=ctx
            ctx,result=coordinator.resolve_persistent_attack_wait_round(ctx,
                commands={"player":BattleCommand(BATTLE_COM_WAIT),
                          pid:BattleCommand(BATTLE_COM_ATTACK,command2=15),
                          eid:BattleCommand(BATTLE_COM_WAIT)},
                initiative_random_subtracts=dict.fromkeys(battle_profiles,0),
                profiles=battle_profiles,attack_rolls={pid:attack},
                defense_profile="newpower_70pct",tie_break_order=("player",pid,eid))
            handoffs=app.observe_owned_attacks(previous_context,ctx,result)
            eligible=[(i,e) for i,e in enumerate(result.round.events)
                      if e.participant_id==pid and e.command1==BATTLE_COM_ATTACK
                      and e.result=="normal" and not e.is_counter and not e.is_combo]
            assert len(handoffs)==len(eligible)
            for handoff,(i,event) in zip(handoffs,eligible,strict=True):
                assert (handoff.sequence,handoff.participant_id,handoff.owner_slot,
                        handoff.battle_slot,handoff.template_id,handoff.variant_id,
                        handoff.graphic_id,handoff.target_slot,handoff.damage)==(
                        i,pid,0,5,actor.template_id.value,actor.variant_id.value,
                        actor.state["graphic_id"],event.resolved_target_slot,event.damage)
                assert handoff.native_action_code is None and handoff.native_direction is None
                assert not handoff.native_action_mapping_verified
                attack_handoffs+=1
                if reviewed_round is None:
                    reviewed_round=(previous_context,ctx,result,handoff.sequence)
            try:
                app.observe_owned_attacks(ctx,ctx,result)
            except ValueError:
                pass
            else:
                raise AssertionError("resolved context reused as pre-round authority")
            if result.after.phase=="finished":
                break
        assert result.after.result=="victory"
        assert result.after.pending_exp_by_participant_id[pid]==reward
        assert result.after.pending_exp_by_participant_id["player"]==0
        trained=coordinator.settle_persistent_group_battle_with_recovered25_exp(ctx,
            pet_level_growth_rolls_by_slot={0:(growth,)*(expected_level-target.level)}
                if number==battle_count else None)
        assert encode_persistent_state(current.player_state)==before
        assert trained.player_position==route[2] and trained.player_state.default_pet_slot==slot
        current=trained
    assert attack_handoffs>0
    print("PET_OWNED_ATTACK_HANDOFF|actual_round=1|owner_slot_distinct=1|identity_bound=1|stale_context_refused=1|native_action_unmapped=1|save_unchanged=1")
    grown=current.player_state.pets[slot]
    assert (grown.state["level"],grown.state["exp"])==(expected_level,expected_exp)
    assert grown.state["max_exp"]==stack.exp_runtime.threshold(expected_level)
    assert grown.growth.internal_vital>pet.growth.internal_vital
    assert grown.skills==pet.skills and grown.growth.alloc_point==pet.growth.alloc_point
    grown_visual,=visual_roster(atlas,atlas_data,current.player_state,templates)
    assert grown_visual==selected_visual
    assert motion_options(grown_visual["reference"],motion_index)==options
    grown_view=presentation_transition(training_start_view,current.player_state,phase="battle_settled",result=result)
    assert [(r["slot"],r["kind"]) for r in grown_view["changes"]]==[(0,"slot_changed")]
    assert grown_view["changes"][0]["before"]["level"]<grown_view["changes"][0]["after"]["level"]
    assert grown_view["native_action_code"] is None and not grown_view["native_action_mapping_verified"]
    app.save_game("source-pet",current)
    grown_bytes=save_file.read_bytes()
    assert grown_bytes and grown_bytes!=captured_bytes
    assert list(save_root.iterdir())==[save_file]
    coordinator=reopen()
    app=PetApplicationFacade(coordinator)
    restored=app.continue_game("source-pet")
    assert coordinator.encounter_frequency==EncounterFrequencyState()
    assert restored.world_flags==current.world_flags
    assert encode_persistent_state(restored.player_state)==encode_persistent_state(current.player_state)
    assert restored.player_position==current.player_position
    assert visual_roster(atlas,atlas_data,restored.player_state,templates)==[grown_visual]
    assert motion_options(grown_visual["reference"],motion_index)==options
    if private_motion_dir is not None:
        owner_local_motion_check(atlas_data,restored.player_state,templates,options,private_motion_dir)
        print("PET_OWNER_LOCAL_MOTION|frame_read=1|stale_refused=1|private_pixels_written=0")
    reloaded_view=presentation_transition(roster_snapshot(current.player_state),restored.player_state,phase="save_reloaded")
    assert not reloaded_view["changes"] and reloaded_view["default_slot_after"]==0
    final=enter(app,restored,route[::-1],area,rolls,selection,birth_roll,expected,
        restored.player_state.pets[slot])
    ally,=final.battle.allied_pets
    assert (ally.level,ally.max_hp,ally.attack,ally.defense,ally.quick)==tuple(
        grown.state[key] for key in ("level","max_hp","attack","defense","quick"))
    assert save_file.read_bytes()==grown_bytes
    assert ally.source_template_id==pet.template_id.value and ally.source_pet_slot==slot.value
    if same_bundle is not None:
        assert same_bundle.inspect(grown_visual["reference"]["graphic_id"])==local_sprite
        routes=same_bundle.coverage_routes(motion_index)
        counts=same_bundle.census(motion_index[0],inspected=routes)
        from collections import Counter
        coverage=Counter(r["coverage"] for r in routes.values())
        assert sum(coverage.values())==379
        assert (coverage["absent"],coverage["ambiguous_group"])==(145,4)
        assert coverage["all_referenced_bitmaps_decoded"]+coverage["some_referenced_bitmaps_decoded"]==230
        assert all(r["selected_resource"] is None and not r["native_playback_verified"]
                   and r["compatible_options"] for r in routes.values())
        duplicate_routes={g:r for g,r in routes.items() if r["coverage"]=="ambiguous_group"}
        assert set(duplicate_routes)=={101152,101153,101154,101155}
        occurrences=[o for r in duplicate_routes.values() for o in r["occurrences"]]
        assert len(occurrences)==8 and len({o["index"] for o in occurrences})==8
        assert all(len({o["offset"] for o in r["occurrences"]})==2 for r in duplicate_routes.values())
        duplicate_coverage=Counter(o["coverage"] for o in occurrences)
        matches=sum(o["exact_physical_segment_candidate_match"] for o in occurrences)
        print("PET_DUPLICATE_SPR_OCCURRENCES|graphics=4|occurrences=8|"+
              "|".join(f"{k}={v}" for k,v in sorted(duplicate_coverage.items()))+
              f"|exact_segment_matches={matches}|native_choice=0")
        partial=[r["local"]["counts"] for r in routes.values()
                 if r["coverage"]=="some_referenced_bitmaps_decoded"]
        reasons=("unresolved","invalid_rd_span","invalid_rd_magic","decode_size_limit",
                 "non_image","unsupported_flag","decode_rejected","decode_geometry_mismatch")
        totals=Counter({k:sum(c.get(k,0) for c in partial) for k in reasons})
        assert sum(totals.values())==sum(c["unique_bitmaps"]-c.get("strict_indexed_decoded",0) for c in partial)
        print("PET_PARTIAL_RD_GAPS|graphics=9|"+
              "|".join(f"{k}={v}" for k,v in sorted(totals.items())))
        rejected=Counter()
        bounded=0
        bounded_complete=0
        for r in routes.values():
            if r["coverage"]!="some_referenced_bitmaps_decoded":
                continue
            local=r["local"]
            c=local["counts"]
            rejected.update(local["decode_rejection_classes"])
            n=c.get("bounded_terminal_zero_candidate",0)
            bounded+=n
            bounded_complete+=int(c["strict_indexed_decoded"]+n==c["unique_bitmaps"])
        assert sum(rejected.values())==totals["decode_rejected"]==10
        assert 0<=bounded<=rejected["output_overflow"]<=10
        assert 0<=bounded_complete<=9
        print("PET_BOUNDED_RD_DIAGNOSTICS|graphics=9|rejected=10|"+
              "|".join(f"{k}={v}" for k,v in sorted(rejected.items()))+
              f"|bounded_candidates={bounded}|candidate_complete_graphics={bounded_complete}|strict_promoted=0")
        current_route=routes[ref["graphic_id"]]
        assert current_route["local"]==local_sprite
        assert {tuple(o[k] for k in ("source","source_id","spr_sha256","sequence_index"))
                for o in options}==set(current_route["compatible_options"])
        print("PET_RESOURCE_COVERAGE_ROUTES|graphics=379|"+ "|".join(f"{k}={v}" for k,v in sorted(coverage.items()))+"|explicit_compatible_options=379|auto_selected=0")
        assert len({g for _,_,g in motion_index[0]})==379
        assert counts["index_present"]+counts["index_absent"]==379
        assert counts["index_present"]>0 and counts["index_absent"]>0
        assert counts.get("strict_indexed_decoded_graphics",0)<=counts.get("parsed",0)
        # The authenticated preserved inventory explicitly contains spr_4.
        # A missing/ambiguous extraction must not be accepted for this pin.
        assert same_bundle.payload_status=="present"
        assert counts["sprite_payload_matches"]==1
        assert counts.get("parsed",0)>0
        assert counts["strict_indexed_decoded_graphics"]>0
        print("PET_SAME_BUNDLE_SPRITE_CENSUS|graphics=379|"+ "|".join(f"{k}={v}" for k,v in sorted(counts.items())))
        print("PET_SAME_BUNDLE_CAPTURE_JOIN|status="+local_sprite["status"]+"|growth_reload_identity=1|render_verified=0")
        # Explicit sample sequence choice is a test input, not native action selection.
        preview=SameBundleRosterPreview(same_bundle,atlas,atlas_data,settled.player_state,templates)
        sample=next(o for o in preview.sequence_options(0) if o["frame_count"]>0)
        choice={k:sample[k] for k in ("record_index","segment_sha256","sequence_index")}
        plan=preview.sequence_for_slot(slot=0,allow_bounded=True,**choice)
        before_frames=tuple(preview.read_frame(plan,i) for i in range(len(plan.frames)))
        assert any(f["pixel_indices"] for f in before_frames)
        # Explicit modern display policy: no native palette, offset, alpha or tick claim.
        from hashlib import sha256
        images=[f for f in before_frames if f["pixel_indices"] is not None]
        policy=PreviewPolicy(max(f["width"] for f in images),max(f["height"] for f in images),
            grayscale_table(),0,False,100)
        def rendered_sequence(play):
            views=[]
            for i in range(len(play.plan.frames)):
                view=play.play() if i==0 else play.advance(policy.interval_ms)[0]
                assert view["index"]==i and view["png"][:8]==b"\x89PNG\r\n\x1a\n"
                assert not view["native_render_verified"] and not view["native_timing_verified"]
                views.append((sha256(view["rgba"]).hexdigest(),sha256(view["png"]).hexdigest(),view["event"]))
            play.pause()
            assert play.advance(policy.interval_ms)==()
            return tuple(views)
        rendered_before=rendered_sequence(FramebufferPlayback(preview,plan,policy))
        assert any(x[0]!=sha256(bytes(policy.width*policy.height*4)).hexdigest() for x in rendered_before)
        preview.replace_roster(restored.player_state,templates)
        try:
            preview.read_frame(plan,0)
        except ValueError as exc:
            assert "stale" in str(exc)
        else:
            raise AssertionError("old local frame plan accepted after reload")
        fresh_plan=preview.sequence_for_slot(slot=0,allow_bounded=True,**choice)
        assert (fresh_plan.template_id,fresh_plan.variant_id,fresh_plan.graphic)==(
            ref["template_id"],ref["variant_id"],ref["graphic_id"])
        assert tuple(preview.read_frame(fresh_plan,i) for i in range(len(fresh_plan.frames)))==before_frames
        assert rendered_sequence(FramebufferPlayback(preview,fresh_plan,policy))==rendered_before
        if desktop_preview_check:
            from tools.pet_source_window_acceptance import verify_source_window
            assert verify_source_window(preview,fresh_plan,policy,
                lambda:preview.replace_roster(restored.player_state,templates))==len(fresh_plan.frames)
            print("PET_SOURCE_DESKTOP_WINDOW|actual_x11_pixels=1|all_sample_frames=1|timer_wrap=1|pause=1|stale_refused=1|native_render=0|screenshots_written=0")
        print("PET_SOURCE_FRAMEBUFFER_PREVIEW|owned_slot=1|all_sample_frames=1|rgba_png=1|modern_clock=1|pause=1|growth_reload=1|original_render=0|pixels_written=0")
        # Actual prior-round event -> pre-round owned slot -> exact local SPR
        # selection -> original indexed RD comparison. Do not infer the native
        # animation from the attack command or choose a candidate implicitly.
        earlier,later,round_result,event_sequence=reviewed_round
        review=app.review_battle_round(earlier,later,round_result,sprites=same_bundle,
            atlas=atlas,atlas_data=atlas_data,templates=templates)
        try:
            r=next(r for r in review.events() if r.sequence==event_sequence)
            assert (r.owner_slot,r.battle_slot,r.graphic_id)==(0,5,ref["graphic_id"])
            assert any(all(o[k]==choice[k] for k in choice) for o in review.options(event_sequence))
            for seq,opt in ((-1,choice),(event_sequence,dict(choice,segment_sha256="0"*64))):
                try:
                    review.playback(seq,opt,policy=policy,allow_bounded=True)
                except ValueError:
                    pass
                else:
                    raise AssertionError("unqualified battle comparison admitted")
            row,round_play=review.playback(event_sequence,choice,policy=policy,allow_bounded=True)
            assert row==r and rendered_sequence(round_play)==rendered_before
            if desktop_preview_check:
                from tools.pet_battle_round_window_acceptance import verify_battle_round_window
                n=verify_battle_round_window(review,event_sequence,choice,policy,allow_bounded=True)
                assert n==len(round_play.plan.frames)
                print("PET_BATTLE_ROUND_SOURCE_WINDOW|actual_round=1|explicit_event=1|explicit_sequence=1|all_source_frames=1|actual_x11_pixels=1|switch_cancels=1|close_revokes=1|native_mapping=0|screenshots_written=0")
        finally:
            review.close()
        assert save_file.read_bytes()==grown_bytes
        assert encode_persistent_state(restored.player_state)==encode_persistent_state(current.player_state)
        print("PET_BATTLE_ROUND_LOCAL_COMPARISON|actual_round=1|pre_round_roster=1|same_bundle_rd=1|framebuffer_equal=1|invalid_refused=1|save_unchanged=1|native_mapping=0")
        from tools.pet_saved_roster_preview import ReadOnlySaveStore,SavedRosterPreview
        read_only=ReadOnlySaveStore(save_root)
        readonly_app=PetApplicationFacade(LocalRuntimeSessionCoordinator(stack=stack,persistence=read_only))
        selector=SavedRosterPreview(readonly_app,"source-pet",same_bundle,atlas,atlas_data,templates,motion_index)
        row,=selector.slots()
        assert row=={"slot":0,"default":True,"template_id":ref["template_id"],
                     "variant_id":ref["variant_id"],"graphic_id":ref["graphic_id"]}
        choices=selector.options(0)
        assert choices["selected"] is None and choices["compatible_metadata"]==options
        try:
            selector.compatible_playback(0,0,policy=policy)
        except ValueError as exc:
            assert "package required" in str(exc)
        else:
            raise AssertionError("compatible resource selected without private package")
        absent={g:r for g,r in routes.items() if r["coverage"]=="absent"}
        assert len(absent)==145 and all(r["compatible_options"] for r in absent.values())
        from collections import Counter
        source_counts=Counter(src for r in absent.values() for src in {o[0] for o in r["compatible_options"]})
        print("PET_MISSING_COMPATIBLE_ROUTES|graphics=145|"+ "|".join(f"{k}={v}" for k,v in sorted(source_counts.items()))+"|package_required=1|auto_selected=0")
        from stoneage_pet_late_motion_assets import GROUPS,ROUTES
        from tools.pet_missing_compatible_batch import inventory_missing,private_replay
        missing_rows=inventory_missing(routes,motion_index[0],GROUPS,ROUTES)
        assert len({r["graphic"] for r in missing_rows})==145
        families=Counter(r["receipt_package"] for r in missing_rows)
        assert sum(families.values())==len(missing_rows)
        print("PET_MISSING_PACKAGE_INVENTORY|graphics=145|options="+str(len(missing_rows))+
            "|receipt_families="+str(len(families))+"|"+
            "|".join(f"{k}={v}" for k,v in sorted(families.items()))+"|actual_private_reads=0")
        # Public CI exercises the real serializer, disk store, original identity
        # projection and both playback adapters. Deliberate test pixels do not
        # represent original art and are never used by the private replay path.
        from tools.pet_missing_compatible_batch import replay_saved_rows
        from io import BytesIO
        from PIL import Image
        class ControlledPngProvider:
            def __init__(self,rows):
                self.allowed={(r["graphic"],r["option"]["source_id"],
                    r["option"]["spr_sha256"],r["option"]["sequence_index"]) for r in rows}
                self.images=[]
                for color in ((30,70,120,255),(80,90,130,255)):
                    out=BytesIO()
                    Image.new("RGBA",(2,3),color).save(out,format="PNG")
                    self.images.append(out.getvalue())
            def runtime_sequence(self,atlas,reference,*,source,source_id,spr_sha256,sequence_index):
                g=reference["graphic_id"]
                if source!="hf74" or (g,source_id,spr_sha256,sequence_index) not in self.allowed:
                    raise ValueError("unqualified controlled option")
                if sum(c["graphic"]==g and c["spr_sha256"]==spr_sha256
                       for c in reference["candidates"])!=1:
                    raise ValueError("missing exact source candidate")
                return dict(source=source,source_id=source_id,spr_sha256=spr_sha256,
                    sequence_index=sequence_index,graphic=g,paths=("fixture-0","fixture-1"),
                    scope="TW85_STRICT_CANDIDATE_COLOR_SEQUENCE",
                    original_timing_verified=False,original_palette_verified=False)
            def read_frame(self,binding,index):
                return self.images[index]
        with TemporaryDirectory(prefix="pet-public-disk-witness-") as controlled_root:
            witness=replay_saved_rows(missing_rows,atlas_data,templates,
                ControlledPngProvider(missing_rows),controlled_root)
        n=len(missing_rows)
        assert witness==dict(options=n,graphics=145,frames=2*n,disk_reload=n,
            framebuffer_equal=n,stale_refused=n,independent_slots=n,save_unchanged=n)
        print("PET_MISSING_DISK_WITNESS|graphics=145|options="+str(n)+
            "|disk_reload="+str(n)+"|framebuffer_equal="+str(n)+
            "|stale_refused="+str(n)+"|independent_slots="+str(n)+
            "|save_unchanged="+str(n)+"|synthetic_pixels=1|actual_private_reads=0")
        if missing_compatible_dir is not None:
            result=private_replay(missing_rows,atlas_data,templates,missing_compatible_dir)
            assert result["graphics"]==145 and result["options"]==len(missing_rows)
            print("PET_OWNER_MISSING_COMPATIBLE_BATCH|"+
                "|".join(f"{k}={v}" for k,v in sorted(result.items()))+
                "|controlled_roster=1|original_render=0|pixels_written=0")
        selected_index=next(i for i,o in enumerate(choices["local"])
                            if all(o[k]==v for k,v in choice.items()))
        selected_play=selector.playback(0,selected_index,allow_bounded=True,policy=policy)
        assert rendered_sequence(selected_play)==rendered_before
        for invalid in (-1,len(choices["local"])):
            try:
                selector.playback(0,invalid,allow_bounded=True,policy=policy)
            except ValueError:
                pass
            else:
                raise AssertionError("invalid explicit sequence accepted")
        try:
            selector.options(1)
        except ValueError:
            pass
        else:
            raise AssertionError("unowned slot accepted")
        try:
            read_only.save("source-pet","forbidden")
        except PermissionError:
            pass
        else:
            raise AssertionError("read-only preview allowed save write")
        if desktop_preview_check:
            from tools.pet_saved_selector_acceptance import (verify_saved_selector,
                verify_compatible_selector,verify_controlled_compatible_window)
            verify_saved_selector(selector,selected_index)
            verify_compatible_selector(selector,missing_index=0)
            verify_controlled_compatible_window()
            print("PET_COMPATIBLE_SELECTOR_GUI|missing_package=1|explicit_direction=1|bounded_toggle=1|slot_switch=1|source_switch=1|actual_x11_pixels=1|synthetic_pixels=1")
            print("PET_SAVED_SELECTOR_GUI|explicit_slot=1|explicit_sequence=1|actual_pixels=1|switch_closes=1|child_reopens=1|save_unchanged=1")
        selector.assert_unchanged()
        assert save_file.read_bytes()==grown_bytes
        print("PET_SAVED_ROSTER_PREVIEW|real_disk_load=1|owned_slot=1|explicit_choice=1|compatible_metadata=1|invalid_refused=1|save_write_refused=1|framebuffer_equal=1")
        assert encode_persistent_state(restored.player_state)==encode_persistent_state(current.player_state)
        assert save_file.read_bytes()==grown_bytes
        print("PET_SOURCE_LOCAL_FRAME_READER|owned_slot=1|explicit_sequence=1|all_sample_frames=1|growth_reload=1|stale_refused=1|native_render=0|pixels_written=0")
    print("PET_SOURCE_MOTION_HANDOFF|source_identity=1|strict_sample_options=1|growth=1|reload=1|explicit_choice_only=1|public_pixels_verified=0")
    print("PET_SOURCE_VISUAL_LIFECYCLE|capture=1|selection=1|growth=1|disk_reload=1|battle_reentry=1|graphic_identity=1|atlas_candidate=1|presentation_events=1|native_action_unmapped=1|pixels_unverified=1")
    print("PET_SOURCE_APPLICATION_LOOP|source_walk=1|capture=1|selected_entry=1|earned_exp=1|source_threshold=1|growth=1|save_reload=1|reentry=1|controlled_inputs=1")
    print("PET_DURABLE_SOURCE_SAVE|disk=1|fresh_coordinator=1|same_slot_replace=1|selection=1|growth=1|transient_cep_reset=1|reentry=1|no_temp_residue=1")


def main():
    p=argparse.ArgumentParser()
    for key in ("client-dat-dir","npc-dir","setup","server-data-dir","server-map-root","mapset","client-adrn","bootstrap"):
        p.add_argument("--"+key,type=Path,required=True)
    p.add_argument("--atlas-archive",type=Path,required=True)
    p.add_argument("--private-motion-dir",type=Path,help="Optional owner-local verified private packages; never used in public CI")
    p.add_argument("--same-bundle-client-root",type=Path)
    p.add_argument("--missing-compatible-dir",type=Path,help="Optional authenticated owner-local replay of missing graphic samples")
    p.add_argument("--desktop-preview-check",action="store_true",help="Verify actual window pixels on a local or virtual display")
    a=p.parse_args()
    if a.missing_compatible_dir and not a.same_bundle_client_root:
        p.error("--missing-compatible-dir requires same-bundle source census")
    if a.desktop_preview_check and not a.same_bundle_client_root:
        p.error("--desktop-preview-check requires same-bundle client resources")
    same_bundle=SameBundleSprites(a.same_bundle_client_root,a.client_adrn) if a.same_bundle_client_root else None
    atlas,atlas_data,motion_index=load_atlas(a.atlas_archive)
    profile=load_runtime_bootstrap_file(a.bootstrap)
    stack=Recovered25LocalRuntimeStack.from_verified_bundle(profile=profile,
        player_state_factory=_player_state,client_dat_dir=a.client_dat_dir,npc_dir=a.npc_dir,
        setup=a.setup,server_data_dir=a.server_data_dir,server_map_root=a.server_map_root,
        mapset_path=a.mapset,client_adrn_path=a.client_adrn)
    with TemporaryDirectory(prefix="pet-source-save-") as directory:
        run(profile,stack,Path(directory),atlas,atlas_data,motion_index,a.private_motion_dir,same_bundle,a.desktop_preview_check,a.missing_compatible_dir)


if __name__=="__main__":
    main()
