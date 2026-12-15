"""Read-only direct relations from the accepted TW85 visual receipt.

No graph closure, canonical identity, action substitution, or gameplay-field transfer.
"""
from collections import defaultdict
from copy import deepcopy
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path

from pet_r123_visual_equivalence import require
from pet_visual_catalog_residual import HF74_BLOB

RECEIPT = Path(__file__).resolve().parents[1] / 'evidence/asset-comparison/pet-visual-catalog-relations-local-r1.json'
RECEIPT_SHA256 = 'a8f98d334a444dbbe03592cc8acce8eb9a3eed106fd47f28570ca8b19ee30c15'
KINDS = {'all_recorded_sequences', 'one_sequence_differs', 'single_recorded_sequence'}


def read_receipt(path=RECEIPT):
    raw = Path(path).read_bytes()
    require(sha256(raw).hexdigest() == RECEIPT_SHA256, 'visual relations receipt identity')
    return json.loads(raw)


class RelationIndex:
    def __init__(self, receipt, groups, records):
        require(receipt['schema'] == 'stoneage.pet.visual-relations.r1' and
                receipt['hf74_blob'] == HF74_BLOB and receipt['canonical_pet_merges'] == 0 and
                receipt['official_species_count'] is None and receipt['unified_game_fields'] is None and
                receipt['original_renderer_verified'] is False and
                receipt['private_pixels_published'] is False, 'relations evidence boundary')
        self._records = frozenset(records)
        self._links = defaultdict(list)
        self._controls = {}
        def bind(gid, graphic, digest):
            ref = groups[str(gid)]
            require(ref['scope'] == 'PET71_NAMED_FULL_MOTION' and
                    (ref['graphic'], ref['spr_sha256']) == (graphic, digest) and
                    digest in records and graphic in records[digest]['graphics'],
                    'visual relation source binding')
            return (gid, graphic, digest)
        seen = set()
        for row in receipt['relations']:
            members = [bind(*m) for m in row['members']]
            kind, count = row['kind'], row['sequences']
            require(kind in KINDS and len(members) >= 2 and
                    len({m[0] for m in members}) == len({m[2] for m in members}) == len(members),
                    'relation membership')
            require((kind == 'single_recorded_sequence') == (count == 1) and
                    (kind == 'one_sequence_differs') == bool(row['differences']), 'relation scope')
            require(kind != 'one_sequence_differs' or
                    (len(members) == 2 and len(row['differences']) == 1 and count > 1),
                    'direct exception scope')
            pairs = list(combinations(members, 2))
            require([f[:2] for f in row['fields']] == [[a[0], b[0]] for a,b in pairs],
                    'pair-specific source words')
            preview = {tuple(p) for p in row['prior_preview_pairs']}
            require(preview <= {(a[0], b[0]) for a,b in pairs}, 'preview pair binding')
            for (a,b), f in zip(pairs, row['fields']):
                key = tuple(sorted((a[2],b[2])))
                require(key not in seen, 'duplicate direct pair')
                seen.add(key)
                for own, peer in ((a,b),(b,a)):
                    self._links[own[2]].append(dict(
                        source='TW85_HF74_R4_R10', own_group=own[0], peer_group=peer[0],
                        peer_graphic=peer[1], peer_sha256=peer[2], kind=kind, sequences=count,
                        differences=deepcopy(row['differences']),
                        different_frames=list(row.get('different_frames', [])),
                        different_sizes=list(row.get('different_sizes', [])),
                        duration_differences=f[2], fourth_word_sequences=f[3],
                        fourth_word_frames=f[4], unequal_lengths=f[5],
                        prior_preview=(a[0],b[0]) in preview))
        for control in receipt['tw10_r10']:
            gid, graphic = control['group'], control['graphic']
            digest = groups[str(gid)]['spr_sha256']
            bind(gid, graphic, digest)
            require(digest not in self._controls and control['strict'] > 0 and
                    control['withheld'] > 0 and control['checked_frames'] > 0 and
                    control['strict'] + control['withheld'] == groups[str(gid)]['animation_headers'],
                    'cross carrier scope')
            self._controls[digest] = deepcopy(control)

    def lookup(self, digest):
        require(digest in self._records, 'unknown catalog resource')
        return dict(direct=deepcopy(self._links.get(digest, [])),
                    cross_carrier=deepcopy(self._controls.get(digest)),
                    canonical_pet_id=None, unified_game_fields=None)


def describe(result):
    lines = []
    for row in result['direct']:
        count, kind = row['sequences'], row['kind']
        if kind == 'one_sequence_differs':
            label = f'{count-1}/{count} 段吻合；差异 {row["differences"]}，帧位 {row["different_frames"]}'
        elif kind == 'single_recorded_sequence':
            label = '仅一段原记录吻合（非完整外观证明）'
        else:
            label = f'{count} 段已记录画面吻合'
        lines.append(f'TW85 HF74 #{row["own_group"]} ↔ #{row["peer_group"]} 图{row["peer_graphic"]}\n'
                     f'{row["peer_sha256"]}\n{label}；duration差异段 {row["duration_differences"]}；'
                     f'第4字段差异段/帧 {row["fourth_word_sequences"]}/{row["fourth_word_frames"]}；'
                     f'不等长段 {row["unequal_lengths"]}；旧预览{"命中" if row["prior_preview"] else "未列入"}')
    if result['cross_carrier']:
        c = result['cross_carrier']
        lines.append(f'TW10 ↔ TW85 R10 图{c["graphic"]}（同SPR指纹）：上下行转换后 '
                     f'{c["strict"]} 段/{c["checked_frames"]} 帧次核对，{c["withheld"]} 段排除。')
    if not lines:
        lines.append('本回执无直接关系；不代表外观唯一或不相同。')
    return '\n\n'.join(lines) + '\n仅直接来源证据，非宠物身份、可互换动作或原版渲染证明。'
