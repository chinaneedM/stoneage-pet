"""Bind real configured recovered25 tables to the accepted local rebirth path.

The source archive and both configured tables are fingerprint-gated. Only
small derived assertions are emitted. Roster/growth/owner/rolls remain
controlled fixtures; not natural historical acquisition or level eligibility.
"""
import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from test_pet_recovered25_rebirth_shared_session import fixtures, setup, OWNER, META, EVENT_71, snapshot
from tools.pet_recovered25_rebirth_base_projection import apply_rebirth_with_base_projection
from tools.stoneage_enemybase_probe import setup_value
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime
from tools.stoneage_recovered25_exp_runtime import load_recovered25_exp_runtime
from tools.stoneage_singleplayer_domain import PetSlot, PetTemplateId
from tools.stoneage_player_growth_model import base_derived_stats
from tools.stoneage_local_runtime_save import encode_local_runtime_save, decode_local_runtime_save
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore

BASE_SHA = "1be7d5226798f7abaabe1f1e74aa1533fcd10e3eaf43f6497d63afa91df3e8b7"
ARCHIVE_SHA = "d71e2e6766e8eac9f3fd1a8d3ab910b4b903daaf5f26f4077f07660d0102faa5"
BASE_RECEIPT_SHA = "7c7a585300ce0a56d833fc92ecb587014df8f726105a460e768dec7224253531"
ROOT = Path(__file__).resolve().parents[1]


def derive(archive, data_dir, setup_path):
    with archive.open("rb") as handle:
        if hashlib.file_digest(handle,"sha256").hexdigest()!=ARCHIVE_SHA:
            raise ValueError("source archive drift")
    configured=setup_value(setup_path,"enemybasefile")
    if not configured:
        raise ValueError("no configured enemybase")
    path=data_dir/Path(configured.replace(chr(92),"/")).name
    if hashlib.sha256(path.read_bytes()).hexdigest()!=BASE_SHA or path.stat().st_size!=147750:
        raise ValueError("configured enemybase fingerprint mismatch")
    base=load_recovered25_enemybase_runtime(data_dir=data_dir,setup=setup_path)
    exp=load_recovered25_exp_runtime(data_dir=data_dir,setup=setup_path)
    if len(base.templates)!=988 or len(exp.values)!=199 or exp.threshold(1)!=2:
        raise AssertionError("configured table census or threshold drift")
    receipt=(ROOT/"evidence/source-screen/recovered25-native-base-projection.json").read_bytes()
    if hashlib.sha256(receipt).hexdigest()!=BASE_RECEIPT_SHA:
        raise ValueError("native receipt drift")
    native=json.loads(receipt)
    for row in native["cases"]:
        if base_derived_stats(*row["internal"])!=row["native_work"]:
            raise AssertionError("shared native base projection regression")
    eligible=[k for k,v in sorted(base.templates.items())
              if k not in (401,718) and type(v.init_num) is int and v.init_num>0]
    target_id=100 if 100 in eligible else eligible[0]
    initnum=base.templates[target_id].init_num
    helper_presence={str(k):k in base.templates for k in (401,718)}
    cases=[]
    for f in fixtures()[:5]:
        before=setup(f)
        target=before.player_state.pets[PetSlot(0)]
        before.player_state.pets[PetSlot(0)]=replace(target,template_id=PetTemplateId(target_id))
        helpers={pet.template_id.value for slot,pet in before.player_state.pets.items() if slot.value}
        if any(k not in base.templates for k in helpers):
            cases.append({"case":f["name"],"status":"BLOCKED_HELPER_TEMPLATE_ABSENT"})
            continue
        payload=encode_local_runtime_save(snapshot(before))
        after,result,trace=apply_rebirth_with_base_projection(before,owner=OWNER,
            enemybase_runtime=base,exp_runtime=exp,offsets=(-2,2,-1,1),
            destinations=(0,1,2,3,0,1,2,3,0,1),pre_equipment_only=True)
        expected=f["name"] in ("first_718","first_401","second_401")
        if result!=int(expected) or encode_local_runtime_save(snapshot(before))!=payload:
            raise AssertionError("unexpected outcome or input mutation")
        row={"case":f["name"],"status":"PASS","result":result}
        if result:
            pet=after.player_state.pets[PetSlot(0)]
            g=pet.growth
            internal=(g.internal_vital,g.internal_strength,g.internal_toughness,g.internal_dexterity)
            stats=base_derived_stats(*internal)
            fields={"level":1,"exp":0,"max_exp":exp.threshold(1),
                    "hp":stats["max_hp"],"max_hp":stats["max_hp"],
                    "attack":stats["attack_power"],"defense":stats["defence_power"],
                    "quick":stats["quick"]}
            if any(pet.state[k]!=v for k,v in fields.items()) or pet.state[META]["count"]!=f["prior"]+1 or EVENT_71 not in after.world_flags:
                raise AssertionError("source-bound post-rebirth state differs")
            with TemporaryDirectory() as tmp:
                store=LocalFilesystemPersistenceStore(Path(tmp))
                encoded=encode_local_runtime_save(snapshot(after))
                store.save("rebirth",encoded)
                restored=decode_local_runtime_save(store.load("rebirth"),
                    expected_contract_id="fixture-contract",expected_world_profile="recovered25")
                if encode_local_runtime_save(restored)!=encoded:
                    raise AssertionError("source-bound save roundtrip drift")
            row.update(level=pet.state["level"],next_exp=pet.state["max_exp"],
                       count=pet.state[META]["count"],save_roundtrip=True)
        cases.append(row)
    return {"schema":"stoneage.pet.recovered25.source_config_rebirth.r1",
            "archive_sha256":ARCHIVE_SHA,"enemybase_sha256":BASE_SHA,
            "enemybase_rows":len(base.templates),"exp_sha256":exp.source_sha256,
            "exp_rows":len(exp.values),"level_one_next_exp":exp.threshold(1),
            "target_template_exists":target_id in base.templates,
            "helper_template_presence":helper_presence,
            "native_base_regression_vectors":len(native["cases"]),
            "cases":cases,"controlled_roster_and_rolls":True,
            "natural_level_or_acquisition_verified":False,
            "original_full_process_started":False,"original_assets_published":False,
            "historical_official_deployment_verified":False,"official_closures":0}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--data-dir",type=Path,required=True)
    p.add_argument("--setup",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.data_dir,a.setup),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
