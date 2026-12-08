"""Opt-in offline starter candidate, using actual saved source master inputs.

Selection is native-verified; individual initialization reuses the shared
birth bridge, pending direct native starter-grant comparison. Never enable
this as an accepted historical default solely because persistence works.
"""
from argparse import ArgumentParser
from dataclasses import dataclass, field, replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType
from typing import Callable

from tools.pet_recovered25_starter_selection import Recovered25StarterSelection
from tools.stoneage_encount_chain_probe import parse_enemy
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime
from tools.stoneage_recovered25_exp_runtime import load_recovered25_exp_runtime
from tools.stoneage_tw10_25_bridge_model import build_pet_birth_bridge, c_atoi
from tools.stoneage_enemybase_probe import parse_file
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_player_birth_model import birth_state
from tools.stoneage_singleplayer_domain import (
    EnemyVariantId, PetActor, PetGrowthState, PetSkill, PetSlot, PetTemplateId,
    PersistentPlayerState, PlayerState,
)
from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file
from tools.stoneage_recovered25_world_profile_adapter import (
    Recovered25WorldProfileAdapter, Recovered25FreshStartFactory,
)
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_SHA = "d71e2e6766e8eac9f3fd1a8d3ab910b4b903daaf5f26f4077f07660d0102faa5"


def digest(path):
    h = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024*1024), b""):
            h.update(chunk)
    return h.hexdigest()


def evidence(stem):
    root = ROOT/"evidence/source-screen"
    payload = (root/(stem+".json")).read_bytes()
    receipt = json.loads((root/(stem+"-receipt.json")).read_bytes())
    assert sha256(payload).hexdigest() == receipt["raw_sha256"]
    return json.loads(payload)


@dataclass(frozen=True)
class SourceStarterMasters:
    rows: tuple
    indices: dict
    templates: object
    exp: object
    initial_status_by_template: dict = field(default_factory=dict)

    @classmethod
    def load(cls, archive, exe, *, additional_status_templates=()):
        if additional_status_templates not in ((), (718,)):
            raise ValueError("outside bounded additional status source scope")
        if digest(archive) != ARCHIVE_SHA:
            raise ValueError("source archive differs")
        proof = evidence("recovered25-starter-grant-preflight")
        fallback = evidence("recovered25-starter-default-fallback")
        lookup = evidence("recovered25-starter-lookup-replay")
        assert digest(exe) == proof["exe_sha256"]
        for rel, value in proof["member_sha256"].items():
            assert digest(exe.parent/rel) == value
        setup = exe.parent/"setup.cf"
        data = exe.parent/"data"
        rows_config = {x["key"]: x for x in fallback["configuration"]["exact_setup_key_rows"]}
        assert set(rows_config) == {"PET1","PET2","PET3","PET4","PETLV"}
        assert all(rows_config["PET"+str(i)]["empty"] for i in range(1,5))
        assert rows_config["PETLV"]["value"] == 1
        _, rows, bad, _, _ = parse_enemy(data/"enemy.txt")
        assert not bad and len(rows) == proof["source_enemy_rows"]
        indices = {}
        for i, row in enumerate(rows):
            assert row["id"] not in indices
            indices[row["id"]] = i
        templates = load_recovered25_enemybase_runtime(data_dir=data,setup=setup)
        exp = load_recovered25_exp_runtime(data_dir=data,setup=setup)
        assert exp.threshold(1) == 2
        for b in proof["candidate_bindings"]:
            i = indices[b["instance"]]
            row = rows[i]
            t = templates.templates[row["tempno"]]
            assert (row["tempno"],row["lv_min"],row["lv_max"]) == (b["template"],1,1)
            assert (t.name,t.graphic_id,t.init_num,t.ai) == (
                b["consensus_name"],b["graphic"],b["initnum"],b["modai"])
        for c in lookup["cases"]:
            assert indices.get(c["selected_id"],-1) == c["native_lookup_index"]
        # Reuse authenticated enemybase, not a hard-coded four-pet table.
        source_rows,_,malformed,_,_=parse_file(data/"enemybase.txt")
        assert not malformed
        starter_ids={b["template"] for b in proof["candidate_bindings"]}
        starter_ids.update(additional_status_templates)
        keys={"graphic_id":"IMGNUMBER","base_graphic_id":"IMGNUMBER",
            "earth":"EARTHAT","water":"WATERAT","fire":"FIREAT","wind":"WINDAT",
            "max_skill_slots":"SLOT","critical":"CRITICAL","counter":"COUNTER",
            "rare":"RARE","poison":"POISON","paralysis":"PARALYSIS","sleep":"SLEEP",
            "stone":"STONE","drunk":"DRUNK","confusion":"CONFUSION"}
        status={}
        for row in source_rows:
            tid=int(row["TEMPNO"])
            if tid not in starter_ids: continue
            assert tid not in status
            status[tid]=MappingProxyType({name:c_atoi(row[key]) for name,key in keys.items()})
        assert set(status)==starter_ids
        return cls(tuple(rows),indices,templates,exp,MappingProxyType(status))

    def lookup(self, enemy_id):
        return self.indices.get(enemy_id,-1)

    def resolve(self, plan):
        if plan.master_index < 0:
            return None
        if self.lookup(plan.enemy_id) != plan.master_index:
            raise ValueError("starter master index identity drift")
        row = self.rows[plan.master_index]
        if row["id"] != plan.enemy_id or (row["lv_min"],row["lv_max"]) != (1,1):
            raise ValueError("outside verified ordinary level-one starter source")
        t = self.templates.templates[row["tempno"]]
        if not t.name:
            raise ValueError("starter template lacks source-qualified name")
        return t


def build_level_one_source_pet(masters, plan, rolls):
    """Common source-master birth projection for a new ordinary level-one pet.

    This does not admit any acquisition action, allocate a roster slot, or
    establish the original post-grant status. The caller owns those boundaries.
    """
    t = masters.resolve(plan)
    if t is None:
        raise ValueError("cannot allocate an unresolved starter")
    if not isinstance(rolls,EnemyBirthRolls) or rolls.level_roll != 1:
        raise ValueError("explicit level-one candidate birth rolls required")
    birth = build_pet_birth_bridge(t,level=1,birth_offsets=rolls.birth_offsets,
                                  spawn_allocation_rolls=rolls.spawn_allocation_rolls)
    fields = birth.combat_projection()
    # These local fixture fields are explicit candidate defaults, not a
    # claim of original starter grant's owner binding, status or loyalty.
    fields.update(name=t.name,exp=0,max_exp=masters.exp.threshold(1),
                  mp=0,max_mp=0,rename_flag=0,free_name="",update_mask=1,
                  poison=0,paralysis=0,sleep=0,stone=0,drunk=0,confusion=0)
    if t.rare is not None:
        fields["rare"]=t.rare
    return PetActor(PetSlot(plan.slot),EnemyVariantId(plan.enemy_id),PetTemplateId(t.tempno),
        None,MappingProxyType(fields),
        tuple(PetSkill(i,MappingProxyType({})) for i in birth.skill_ids),
        PetGrowthState(birth.pet_rank,birth.alloc_point,birth.internal_vital,
                       birth.internal_strength,birth.internal_toughness,
                       birth.internal_dexterity,0))

def candidate_pet(masters, plan, rolls):
    """Retain the exact existing starter candidate marker and projection."""
    pet=build_level_one_source_pet(masters,plan,rolls)
    return replace(pet,state=MappingProxyType({
        **pet.state,"recovered25_starter_candidate":True}))


@dataclass
class CandidateStarterPlayerFactory:
    """Attach the candidate to the existing new-game player factory port."""
    masters: SourceStarterMasters
    selection: Recovered25StarterSelection
    player_factory: Callable
    roll_factory: Callable

    def __call__(self, ordinal):
        if type(ordinal) is not int or ordinal not in (1,2,3,4):
            raise ValueError("fresh-start ordinal must be 1..4")
        state=self.player_factory(ordinal)
        if not isinstance(state,PersistentPlayerState) or state.character is None:
            raise ValueError("new player state required")
        if state.pets or state.default_pet_slot is not None:
            raise ValueError("candidate starter refuses nonempty existing roster")
        elder=birth_state(ordinal-1)["last_talk_elder"]
        plans=self.selection.plan(elder,self.masters.lookup)
        pets={}
        for plan in plans:
            if plan.master_index<0:
                continue
            pet=candidate_pet(self.masters,plan,self.roll_factory(plan))
            pets[pet.slot]=pet
        if len(pets)!=1:
            raise ValueError("outside saved blank-extra-slot starter configuration")
        return replace(state,pets=pets)


def run(archive,exe):
    masters=SourceStarterMasters.load(archive,exe)
    profile=load_runtime_bootstrap_file(ROOT/".shared-governance/game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    adapter=Recovered25WorldProfileAdapter.from_repository(profile)
    def base(ordinal):
        # Controlled local player fixture; no original character creation claim.
        return PersistentPlayerState(character=PlayerState(MappingProxyType({
            "name":"local-test","level":1,"exp":0,"max_exp":masters.exp.threshold(1),
            "hp":40,"max_hp":40,"attack":10,"defense":10,"quick":10,"mp":0,"max_mp":0,
        })))
    def rolls(plan):
        return EnemyBirthRolls(1,(0,0,0,0),(0,1,2,3,0,1,2,3,0,1))
    def coordinator(root,selection):
        wrapped=CandidateStarterPlayerFactory(masters,selection,base,rolls)
        stack=Recovered25LocalRuntimeStack(profile=profile,world_adapter=adapter,
            region_provider=None,transition_resolver=None,transition_evaluator=None,
            fresh_start_factory=Recovered25FreshStartFactory(adapter,wrapped),
            enemybase_runtime=masters.templates,exp_runtime=masters.exp)
        return LocalRuntimeSessionCoordinator(stack,LocalFilesystemPersistenceStore(root))
    def check(c,ordinal,key,expected):
        s=c.new_game(ordinal)
        assert s.hometown_ordinal==ordinal
        assert s.player_position==adapter.hometown_positions()[ordinal]
        assert set(s.player_state.pets)=={PetSlot(0)}
        pet=s.player_state.pets[PetSlot(0)]
        assert pet.variant_id.value==expected
        assert (pet.state["level"],pet.state["exp"],pet.state["max_exp"])==(1,0,2)
        assert pet.state["hp"]==pet.state["max_hp"] and pet.growth is not None
        assert pet.state["recovered25_starter_candidate"] is True
        c.save_game(key,s)
        resumed=c.continue_game(key)
        assert resumed.player_state.pets[PetSlot(0)]==pet
        assert resumed.player_position==s.player_position
        return dict(ordinal=ordinal,enemy=expected,template=pet.template_id.value,
            name=pet.state["name"],level=pet.state["level"],graphic=pet.state["graphic_id"],
            skill_ids=[x.template_id for x in pet.skills],hp=pet.state["hp"],
            next_exp=pet.state["max_exp"],save_reload=True)
    with TemporaryDirectory() as tmp:
        root=Path(tmp)
        independent=[check(coordinator(root,Recovered25StarterSelection()),i,"village"+str(i),i)
                     for i in range(1,5)]
        c=coordinator(root,Recovered25StarterSelection())
        sequence=[check(c,2,"first",2),check(c,4,"second",2)]
    return dict(schema="stoneage.pet.recovered25.starter_new_game_candidate.r1",
        archive_sha256=ARCHIVE_SHA,independent=independent,same_process=sequence,
        original_master_inputs=True,native_verified_selection=True,existing_new_game_port=True,
        shared_birth_projection_candidate=True,controlled_player_and_rng=True,
        native_starter_grant_equivalence=False,owner_loyalty_initialization_verified=False,
        full_original_process_started=False,historical_official_deployment_verified=False,
        original_assets_published=False,official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=ArgumentParser();p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args();print(json.dumps(run(a.archive,a.exe),sort_keys=True))
