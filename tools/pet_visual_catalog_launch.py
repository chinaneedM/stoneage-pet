"""Offline PET launch preflight: path/size checks, not runtime acceptance."""
import argparse
from hashlib import sha1, sha256
import json
from pathlib import Path
from pet_visual_catalog_residual import ADDITIONAL, HF74_BLOB
from stoneage_pet_late_motion_assets import PINS
from pet_r123_visual_equivalence import BASELINE
from pet_display_source_audit import verify_r101
from pet_visual_catalog_relation_query import read_receipt

R123_BYTES=194908192
BASELINE_BYTES=12523163
# The earlier full-directory audit read 21 of 23 pinned split packages.
# These two lengths are the unique pair matching the observed byte difference.
# This is an inventory inference, not a proof of future loader dependencies.
ADVISORY_SPLITS={'StoneAge-PET-R5-Part-2.zip','StoneAge-PET-R6-Assets-1.zip'}


def file_check(path, size=None, verifier=None):
    try:
        if not path.is_file():
            return 'MISSING_FILE'
        if size is not None and path.stat().st_size != size:
            return 'WRONG_LENGTH'
        if verifier is not None:
            verifier(path)
            return 'IDENTITY_CHECKED'
        return 'LENGTH_ONLY'
    except (OSError, ValueError, KeyError, TypeError):
        return 'READ_OR_IDENTITY_FAILED'


def baseline_identity(path):
    if sha256(path.read_bytes()).hexdigest()!=BASELINE:
        raise ValueError('baseline identity')


def hf74_identity(path):
    raw=path.read_bytes()
    if sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()!=HF74_BLOB:
        raise ValueError('HF74 identity')


def preflight(r123, baseline, late_directory, hf74, *, r101=None, tick_ms=None):
    rows={}
    paths={}
    def add(label,path,size=None,verify=None):
        paths[label]=Path(path)
        rows[label]=file_check(paths[label],size,verify)
    add('R123',r123,R123_BYTES)
    add('baseline',baseline,BASELINE_BYTES,baseline_identity)
    add('HF74',hf74,verify=hf74_identity)
    # All admitted catalog archive pins, including two additional residual splits.
    for name,(size,_) in sorted((PINS|ADDITIONAL).items()):
        add(name,Path(late_directory)/name,size)
    if tick_ms is not None:
        if type(tick_ms) is not int or not 1<=tick_ms<=250 or r101 is None:
            rows['R101']='INVALID_TICK_OR_MISSING_RECEIPT'
        else:
            add('R101',r101,verify=verify_r101)
    elif r101 is not None:
        rows['R101']='TICK_REQUIRED'
    try:
        read_receipt()
        rows['relations']='IDENTITY_CHECKED'
    except (OSError,ValueError,KeyError,TypeError):
        rows['relations']='READ_OR_IDENTITY_FAILED'
    # No distinct required input may silently point to the same physical file.
    # Compare actual file identity, including hardlinks, not just path strings.
    names=list(paths)
    for i,a in enumerate(names):
        for b in names[i+1:]:
            try:
                same=paths[a].samefile(paths[b])
            except OSError:
                same=False
            if same:
                rows[a]=rows[b]='ALIASED_INPUT'
    advisory={name:rows[name] for name in ADVISORY_SPLITS if name in rows}
    ready=all(status in ('LENGTH_ONLY','IDENTITY_CHECKED') for name,status in rows.items()
              if name not in advisory)
    complete=all(status in ('LENGTH_ONLY','IDENTITY_CHECKED') for status in rows.values())
    return dict(schema='stoneage.pet.launch-preflight.r1',ready_for_verified_load=ready,
                inputs=rows,advisory_split_inputs=advisory,full_pinned_inventory_present=complete,
                archive_hashes_verified=False,private_runtime_verified=False,
                original_renderer_verified=False,official_species_count=None)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('r123','baseline','late_directory','hf74'):
        p.add_argument(name,type=Path)
    p.add_argument('--r101',type=Path)
    p.add_argument('--tw10-tick-ms',type=int)
    a=p.parse_args()
    report=preflight(a.r123,a.baseline,a.late_directory,a.hf74,r101=a.r101,tick_ms=a.tw10_tick_ms)
    print(json.dumps(report,ensure_ascii=True,sort_keys=True,indent=2))
    return 0 if report['ready_for_verified_load'] else 2


if __name__=='__main__':raise SystemExit(main())
