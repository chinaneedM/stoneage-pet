"""Controlled native pet roster session, using real shared birth/EXP/save code.

This is a source-qualified developer fixture, not natural capture or a game
release. Private image packages remain owner-local; the export contains only
already-public code and a two-graphic projection of verified atlas metadata.
"""
import argparse
from dataclasses import asdict, replace
from hashlib import sha256
import json
import sys
from pathlib import Path
from types import MappingProxyType

# Support direct execution from an exported bundle without PYTHONPATH.
for folder in (Path(__file__).resolve().parent, Path(__file__).resolve().parents[1]):
    if str(folder) not in sys.path:
        sys.path.insert(0,str(folder))

from stoneage_pet_offline_atlas import payload, runtime_visual_reference, runtime_roster_visual_references
from stoneage_pet_private_assets import R123Assets
from stoneage_pet_late_motion_assets import LateMotionAssets
from stoneage_pet_roster_preview_assets import RuntimeRosterAssets
from stoneage_pet_presentation_events import roster_snapshot, presentation_transition
from tools.stoneage_singleplayer_domain import (
    PersistentPlayerState, PetActor, PetSlot, PetTemplateId, EnemyVariantId,
    PetGrowthState, PetSkill,
)
from tools.stoneage_tw10_25_bridge_model import PetTemplateBridge, build_pet_birth_bridge
from tools.stoneage_pet_growth_model import (
    resolve_pet_exp_growth_transition, unpack_growth_base, PetLevelGrowthRolls, RANK_ROLL_RANGES,
)
from tools.stoneage_player_growth_model import PER_LEVEL_EXP, base_derived_stats
from tools.stoneage_singleplayer_persistence import encode_persistent_state, decode_persistent_state
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore

SCHEMA = "stoneage.pet.controlled-native-roster.r1"
ROOT = Path(__file__).resolve().parents[1]
SOURCE_TABLE = "research/recovered/STONEAGE-PET-MODULE-10-ORIGINAL-MIXED25-SERVER-TABLES-R1.json"
SOURCE_TABLE_BLOB = "25a37aeb134fb180e322e7dc335029b7374452d8"
BINDINGS = {
    113: dict(source="tw10", source_id="PET-000048",
              spr_sha256="0be2deee9bc390903efc8e6f5f600b4aaf3cac2f0ee140cdd4d590e2300d3ec9", sequence_index=0),
    718: dict(source="hf74", source_id="414",
              spr_sha256="01b99009142ed6ddecdc467a324ee89b4ea5b28dfe7a8b488b8dee8a3c0d6df6", sequence_index=0),
}
VARIANTS = {113:119, 718:1479}


def fixture_inputs():
    """Project only two known test templates from the exact verified public inputs."""
    from stoneage_pet_source_lookup import blob
    raw = (ROOT / SOURCE_TABLE).read_bytes()
    if blob(raw) != SOURCE_TABLE_BLOB:
        raise ValueError("source table fingerprint mismatch")
    data = json.loads(raw)["source_rows"]
    table = {r[1]:r for r in data["enemybase.txt"]}
    variants = {r[1]:r[2] for r in data["enemy.txt"]}
    templates = {}
    for tid, vid in VARIANTS.items():
        row = table[tid]
        if variants[vid] != tid or row[3] != 1:
            raise ValueError("source template/variant mismatch")
        templates[tid] = PetTemplateBridge(
            tempno=tid,graphic_id=row[2],name="昆伊" if tid==113 else None,
            ai=150 if tid==113 else 0,earth=int(row[10]),water=int(row[11]),
            fire=int(row[12]),wind=int(row[13]),skill_slots=row[14],
            skill_ids=tuple(v for v in row[15] if v is not None and v>0),
            init_num=int(row[4]),level_up_point=int(float(row[5])),
            base_vital=int(row[6]),base_strength=int(row[7]),
            base_toughness=int(row[8]),base_dexterity=int(row[9]))
    full=payload()
    graphics={t.graphic_id for t in templates.values()}
    rows, seen, groups = [], {}, {}
    for digest, group in full["model_resource_index"]["resource_groups"].items():
        edges=[]
        for edge in group["edges"]:
            if edge["graphic"] not in graphics:
                continue
            i=edge["row"]
            if i not in seen:
                seen[i]=len(rows)
                r=full["rows"][i]
                detail=r["detail"]
                rows.append({"source":r["source"],"pointer":r["pointer"],"labels":r["labels"],
                             "detail":{k:detail[k] for k in ("pet_id","program","slot") if k in detail}})
            edges.append({**edge,"row":seen[i]})
        if edges:
            groups[digest]={"edges":edges}
    projection={"rows":rows,"sources":full["sources"],
        "model_resource_index":{"resource_groups":groups},
        "resource_inheritance":{"nonpositive_geometry_by_hash":{
            h:full["resource_inheritance"]["nonpositive_geometry_by_hash"][h]
            for h in groups if h in full["resource_inheritance"]["nonpositive_geometry_by_hash"]}},
        "runtime_residual_resources":{str(g):full["runtime_residual_resources"][str(g)]
            for g in graphics if str(g) in full["runtime_residual_resources"]}}
    for tid,t in templates.items():
        actor=make_actor(0,t,"projection check")
        args=dict(source_version="recovered25",actor=actor,template=t)
        if runtime_visual_reference(full,**args)!=runtime_visual_reference(projection,**args):
            raise ValueError("compact reference differs from full atlas")
    return {"schema":SCHEMA,"source_table_git_blob":SOURCE_TABLE_BLOB,
            "templates":{str(k):asdict(t) for k,t in templates.items()},"atlas":projection}


def make_actor(slot, template, name):
    birth=build_pet_birth_bridge(template,level=1,birth_offsets=(-1,0,1,2),
                                 spawn_allocation_rolls=(0,1,2,3,3,0,1,2,3,3))
    growth=PetGrowthState(birth.pet_rank,birth.alloc_point,birth.internal_vital,
                         birth.internal_strength,birth.internal_toughness,birth.internal_dexterity,0)
    return PetActor(PetSlot(slot),EnemyVariantId(VARIANTS[template.tempno]),PetTemplateId(template.tempno),
                    None,MappingProxyType({**birth.combat_projection(),"name":name,"free_name":"",
                                            "exp":0,"max_exp":2}),
                    tuple(PetSkill(i,MappingProxyType({})) for i in template.skill_ids),growth)


class ControlledRosterSession:
    """Isolated test save; all state transitions are explicit controlled inputs."""
    def __init__(self, inputs, store):
        if inputs["schema"]!=SCHEMA or inputs["source_table_git_blob"]!=SOURCE_TABLE_BLOB:
            raise ValueError("unsupported preview fixture input")
        self.atlas=inputs["atlas"]
        self.templates={int(k):PetTemplateBridge(**{**v,
            "skill_ids":tuple(v["skill_ids"]),"skill_slot_ids":tuple(v["skill_slot_ids"])})
            for k,v in inputs["templates"].items()}
        self.store=store
        self.player=PersistentPlayerState()
        self.add(0,113,"昆伊 A")
        self.add(1,718,"100451")
        self.add(2,113,"昆伊 B")
        self.player=replace(self.player,default_pet_slot=PetSlot(2))

    def bindings(self):
        return {s.value:dict(BINDINGS[p.template_id.value]) for s,p in self.player.pets.items()}

    def add(self, slot, tid, name):
        key=PetSlot(slot)
        if key in self.player.pets:
            raise ValueError("occupied fixture slot")
        pet=make_actor(slot,self.templates[tid],name)
        self.player=replace(self.player,pets={**self.player.pets,key:pet})

    def remove(self, slot):
        key=PetSlot(slot)
        if key not in self.player.pets:
            raise ValueError("empty fixture slot")
        self.player=replace(self.player,pets={s:p for s,p in self.player.pets.items() if s!=key},
            default_pet_slot=None if self.player.default_pet_slot==key else self.player.default_pet_slot)

    def award_one(self, slot):
        key=PetSlot(slot)
        pet=self.player.pets[key]
        # The two original lifecycle thresholds for the source target are
        # 2 and 6; this bounded test does not extrapolate further levels.
        if pet.template_id.value!=113 or pet.state["level"]!=1:
            raise ValueError("controlled EXP replay only supports level-1 template 113")
        g=pet.growth
        rolls=(PetLevelGrowthRolls((0,1,2,3,0,1,2,3,0,1),RANK_ROLL_RANGES[g.pet_rank][1]),) if pet.state["exp"]+1>=2 else ()
        t=resolve_pet_exp_growth_transition(pet.state["level"],pet.state["exp"],1,pet.state["max_exp"],
            profile=PER_LEVEL_EXP,next_max_exp_by_level={2:6},growth_base=unpack_growth_base(g.alloc_point),
            rank=g.pet_rank,current_internal_stats=(g.internal_vital,g.internal_strength,g.internal_toughness,g.internal_dexterity),
            current_variable_ai=g.variable_ai,level_rolls=rolls)
        growth=PetGrowthState(g.pet_rank,g.alloc_point,*t.growth.end_internal_stats,t.growth.end_variable_ai)
        stats=base_derived_stats(*t.growth.end_internal_stats)
        changed=replace(pet,growth=growth,state=MappingProxyType({**pet.state,
            "level":t.end_level,"exp":t.end_exp,"max_exp":t.next_max_exp,"max_hp":stats["max_hp"],
            "hp":min(pet.state["hp"],stats["max_hp"]),"attack":stats["attack_power"],
            "defense":stats["defence_power"],"quick":stats["quick"]}))
        self.player=replace(self.player,pets={**self.player.pets,key:changed})
        return t

    def save(self,key):
        self.store.save(key,encode_persistent_state(self.player))

    def restore(self,key):
        raw=self.store.load(key)
        if raw is None:
            raise ValueError("fixture save missing")
        candidate=decode_persistent_state(raw)
        # This test program does not open arbitrary real player saves.
        for pet in candidate.pets.values():
            if pet.template_id.value not in VARIANTS or VARIANTS[pet.template_id.value]!=pet.variant_id.value:
                raise ValueError("unsupported fixture save pet")
        runtime_roster_visual_references(self.atlas,source_version="recovered25",player=candidate,templates=self.templates)
        self.player=candidate


def make_window(root, session, providers, **options):
    import tkinter as tk
    from stoneage_pet_desktop_preview import RosterDesktopPreview
    assets=RuntimeRosterAssets(session.atlas,source_version="recovered25",player=session.player,
                              templates=session.templates,providers=providers)
    panel=RosterDesktopPreview(root,assets,session.bindings(),**options)
    root.title("StoneAge PET - controlled roster test (not a game release)")
    controls=tk.Frame(root)
    controls.pack()
    event_text=tk.StringVar(value="No state transition yet; no inferred original SPR action")
    tk.Label(root,textvariable=event_text).pack()
    panel.last_presentation_event=None
    def transition(fn,phase):
        old=session.player
        before=roster_snapshot(old)
        try:
            slot=panel.plan["roster"]["slot"] if panel.plan else 0
            fn(slot)
            event=presentation_transition(before,session.player,phase=phase)
            panel.refresh_roster(session.player,session.templates,session.bindings())
            panel.last_presentation_event=event
            event_text.set(phase+": "+", ".join(f"{c['kind']} {c['slot']}" for c in event['changes'])
                           +" | native action unresolved")
            if PetSlot(slot) in session.player.pets:
                panel.select_slot(slot)
        except (ValueError,KeyError,OSError) as exc:
            session.player=old
            panel.info.set(f"Controlled operation refused: {exc}")
    for label,fn,phase in (
        ("Controlled +1 EXP",session.award_one,"fixture_exp"),
        ("Remove selected",session.remove,"fixture_remove"),
        ("Add helper",lambda _:session.add(1,718,"100451"),"fixture_add"),
        ("Save fixture",lambda _:session.save("manual"),"fixture_save"),
        ("Load fixture",lambda _:session.restore("manual"),"fixture_restore")):
        tk.Button(controls,text=label,command=lambda f=fn,p=phase:transition(f,p)).pack(side="left")
    return panel


def main():
    import tkinter as tk
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs",type=Path,required=True)
    p.add_argument("--r123",type=Path,required=True)
    p.add_argument("--splits",type=Path,required=True)
    p.add_argument("--save-directory",type=Path,required=True)
    p.add_argument("--tw10-tick-ms",type=int,help="Explicit modern preview tick for R101 TW10 timing")
    args=p.parse_args()
    session=ControlledRosterSession(json.loads(args.inputs.read_bytes()),LocalFilesystemPersistenceStore(args.save_directory))
    with R123Assets(args.r123) as early, LateMotionAssets(args.splits,color_preview=True) as late:
        root=tk.Tk()
        panel=make_window(root,session,{"tw10":early,"hf74":late},preview_ms=160,zoom=1,tw10_tick_ms=args.tw10_tick_ms)
        panel.select_slot(0)
        root.mainloop()


if __name__=="__main__":
    main()
