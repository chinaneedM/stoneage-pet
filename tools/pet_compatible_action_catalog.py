"""Explicit source action/direction catalog, not a native gameplay mapping.

HF74 headers are admitted through an already qualified owned-slot sample.
Listing is metadata-only; the existing provider validates every selected plan
and its pixels on playback. No private asset is copied to the save or Git.
"""
from collections import Counter
from tools.pet_tw10_attack_preview import attack_group,source_events

OPTION_KEYS=("source","source_id","spr_sha256","sequence_index")


def _entry(option,header,grade,*,sample=False):
    if set(option)!=set(OPTION_KEYS):
        raise ValueError("invalid explicit source option")
    fields={k:header[k] for k in ("index","action","direction","duration","count")}
    if (any(type(v) is not int or v<0 for v in fields.values())
            or fields["index"]!=option["sequence_index"]
            or not 0<=fields["direction"]<=7):
        raise ValueError("invalid source action header")
    if grade!="SENTINEL" and fields["count"]<=0:
        raise ValueError("empty drawable source sequence")
    return dict(option=dict(option),action=fields["action"],direction=fields["direction"],
                duration_raw=fields["duration"],frame_count=fields["count"],
                grade=grade,sample_only=sample,native_action_mapping_verified=False)


def receipt_catalog(sample,group,*,sentinel_headers=()):
    """Keep actual source indices and pairs, including missing/duplicate pairs."""
    rows=[]
    for key,grade in (("sequences","STRICT"),("bounded_sequences","BOUNDED")):
        for header in group.get(key,[]):
            if header["count"]!=len(header["frames"]):
                raise ValueError("source frame count mismatch")
            rows.append(_entry(dict(sample,sequence_index=header["index"]),header,grade))
    for header in sentinel_headers:
        rows.append(_entry(dict(sample,sequence_index=header["index"]),header,"SENTINEL"))
    rows.sort(key=lambda row:row["option"]["sequence_index"])
    if (type(group["all_source_sequences"]) is not int
            or [r["option"]["sequence_index"] for r in rows]!=list(range(group["all_source_sequences"]))
            or group.get("mixed_sequences") or group.get("unresolved_sequences")):
        raise ValueError("source catalog inventory mismatch")
    return tuple(rows)


def catalog_for_samples(assets,slot,samples):
    """Expand only explicitly qualified source groups for this owned slot."""
    samples=tuple(samples)
    if any(set(sample)!=set(OPTION_KEYS) for sample in samples):
        raise ValueError("invalid explicit source option")
    rows=[]
    seen=set()
    for sample in samples:
        source=sample["source"]
        provider=None if assets is None else assets.providers.get(source)
        if provider is None:
            rows.append(dict(option=dict(sample),action=None,direction=None,
                duration_raw=None,frame_count=None,grade="PACKAGE_REQUIRED",
                sample_only=True,native_action_mapping_verified=False))
            continue
        anchor=assets.sequence_for_slot(slot=slot,**sample)
        if source!="hf74":
            if attack_group(anchor):
                key=tuple(sample[k] for k in OPTION_KEYS[:-1])
                if key in seen:
                    continue
                seen.add(key)
                # Preserve the explicit sample, then add only the eight
                # hash-qualified attack positions, not other inferred actions.
                indices=sorted({*(s["sequence_index"] for s in samples
                    if tuple(s[k] for k in OPTION_KEYS[:-1])==key),*(7*d for d in range(8))})
                for index in indices:
                    option=dict(sample,sequence_index=index)
                    plan=assets.sequence_for_slot(slot=slot,**option)
                    if index in range(0,56,7):
                        source_events(assets,plan)
                    rows.append(_entry(option,dict(index=index,action=plan["action"],
                        direction=plan["direction"],duration=plan["duration_raw"],
                        count=len(plan["paths"])),"STRICT",sample=index not in range(0,56,7)))
                continue
            rows.append(_entry(sample,dict(index=sample["sequence_index"],
                action=anchor["action"],direction=anchor["direction"],
                duration=anchor["duration_raw"],count=len(anchor["paths"])),
                "STRICT",sample=True))
            continue
        from stoneage_pet_late_motion_assets import (LateMotionAssets,GROUPS,
            _SENTINEL_LAYOUT,SENTINEL_INDICES,_sentinel_header)
        if not isinstance(provider,LateMotionAssets):
            raise ValueError("authenticated late-motion provider required")
        key=tuple(sample[k] for k in OPTION_KEYS[:-1])
        if key in seen:
            continue
        seen.add(key)
        gid=int(sample["source_id"])
        route,graphic,digest=GROUPS[gid]
        group=provider._receipt(route)["motion_groups"][sample["source_id"]]
        if (graphic,digest)!=(anchor["graphic"],anchor["spr_sha256"]):
            raise ValueError("source catalog identity mismatch")
        sentinels=tuple(_sentinel_header(gid,i) for i in SENTINEL_INDICES) if gid in _SENTINEL_LAYOUT else ()
        rows.extend(receipt_catalog(sample,group,sentinel_headers=sentinels))
    return tuple(rows)


def explicit_action(rows,*,source,source_id,spr_sha256,action,direction):
    """No fallback, automatic group selection or semantic action inference."""
    if type(action) is not int or type(direction) is not int or action<0 or not 0<=direction<=7:
        raise ValueError("invalid action or direction")
    matches=[r for r in rows if (r["option"]["source"],r["option"]["source_id"],
        r["option"]["spr_sha256"],r["action"],r["direction"])==
        (source,source_id,spr_sha256,action,direction)]
    if len(matches)!=1:
        raise ValueError("action/direction unavailable or ambiguous; select exact sequence")
    return matches[0]


def playback_option(row,*,allow_bounded=False):
    if type(allow_bounded) is not bool:
        raise ValueError("explicit boolean bounded policy required")
    if row["grade"]!="STRICT" and not (allow_bounded and row["grade"]=="BOUNDED"):
        raise ValueError("source sequence is not admitted by preview policy")
    return dict(row["option"])
