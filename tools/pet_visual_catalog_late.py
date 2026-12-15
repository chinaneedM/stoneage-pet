"""Extend the visual-only catalog with verified missing R8 motion groups."""
import argparse
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
from PIL import Image
from pet_visual_catalog import Catalog, Window, require
from stoneage_pet_late_motion_assets import GROUPS, NAMED_GROUPS, LateMotionAssets


def require_late_option(h, option):
    """Bind visible catalog metadata to the independently replayed HF74 plan."""
    plan = option.get('late_plan')
    gid = option.get('position')
    require(type(gid) is int and gid in GROUPS and isinstance(plan, dict),
            'late catalog group binding')
    route, graphic, digest = GROUPS[gid]
    lane = next((n for n in ('r10','r9','r8','r7','r6','r4') if route.startswith(n)), None)
    require(lane is not None and option.get('source') == 'tw85_' + lane
            and h == digest and option.get('graphic') == graphic
            and plan.get('source') == 'hf74' and plan.get('source_id') == str(gid)
            and plan.get('graphic') == graphic and plan.get('spr_sha256') == digest,
            'late catalog carrier identity mismatch')
    require(all(option.get(k) == plan.get(k) for k in
                ('action','direction','duration_raw','scope'))
            and option.get('paths') == tuple(plan.get('paths', ()))
            and bool(option.get('paths')), 'late catalog action binding mismatch')
    return plan


class R8Catalog(Catalog):
    def __init__(self, archive, baseline, late_directory):
        super().__init__(archive, baseline)
        self.late = LateMotionAssets(late_directory)
        self.added = set()
        try:
            self._extend()
        except BaseException:
            self.close()
            raise

    def close(self):
        if hasattr(self, 'late'):
            self.late.close()
        super().close()

    def _extend(self):
        for gid, (route, graphic, digest) in sorted(GROUPS.items()):
            if not route.startswith('r8') or digest not in self.records:
                continue
            record = self.records[digest]
            if record['options']:
                continue
            require(graphic in record['graphics'] and gid in NAMED_GROUPS, 'R8 catalog identity')
            _, _, count, _ = NAMED_GROUPS[gid]
            options = []
            for index in range(count):
                plan = self.late.sequence(source='hf74', source_id=str(gid), graphic=graphic,
                                          spr_sha256=digest, sequence_index=index)
                if not plan['paths']:
                    continue
                require(plan['scope'] == 'TW85_STRICT_GRAYSCALE_SEQUENCE', 'R8 strict sequence')
                options.append(dict(source='tw85_r8', position=gid, name=' / '.join(record['names']),
                                    graphic=graphic, action=plan['action'], direction=plan['direction'],
                                    duration_raw=plan['duration_raw'], paths=tuple(plan['paths']),
                                    scope=plan['scope'], late_plan=plan))
            require(bool(options), 'R8 missing drawable sequences')
            # Read every frame of one sequence before promoting availability.
            for i in range(len(options[0]['paths'])):
                self._late_frame(digest, options[0], i)
            record['options'].extend(options)
            self.added.add(digest)
        self.keys.sort(key=lambda h: (not bool(self.records[h]['options']), self.records[h]['names'], h))

    def _late_frame(self, h, option, index):
        plan = require_late_option(h, option)
        raw = self.late.read_frame(plan, index)
        with Image.open(BytesIO(raw)) as im:
            im.load()
            require(im.mode == 'L' and im.width > 0 and im.height > 0, 'R8 decoded grayscale frame')
            return im.convert('RGBA')

    def frame(self, h, option, index):
        require(h in self.records, 'unknown resource')
        choices = self.records[h]['options']
        require(type(option) is int and 0 <= option < len(choices), 'option unavailable')
        o = choices[option]
        if o['source'] != 'tw85_r8':
            return super().frame(h, option, index)
        require(type(index) is int and 0 <= index < len(o['paths']), 'frame range')
        return self._late_frame(h, o, index)

    def summary(self):
        return dict(**super().summary(), added_r8_resources=len(self.added),
                    r8_verified_first_sequence_frames=sum(len(self.records[h]['options'][0]['paths']) for h in self.added),
                    r8_action_options=sum(len(self.records[h]['options']) for h in self.added),
                    original_palette_verified=False, original_timing_verified=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('r123', type=Path)
    p.add_argument('baseline', type=Path)
    p.add_argument('late_directory', type=Path)
    p.add_argument('--audit', action='store_true')
    a = p.parse_args()
    c = R8Catalog(a.r123, a.baseline, a.late_directory)
    try:
        if a.audit:
            print(json.dumps(c.summary(), sort_keys=True))
        else:
            import tkinter as tk
            root = tk.Tk()
            Window(root, c)
            root.mainloop()
    finally:
        c.close()


if __name__ == '__main__':
    main()
