"""Extend accepted visual catalog with remaining strict R4/R6/R7 sequences."""
import argparse
import json
from pathlib import Path
from collections import Counter
from pet_visual_catalog_r910 import R910Catalog, Window, require
from stoneage_pet_late_motion_assets import GROUPS, NAMED_GROUPS, R10_BOUNDED_INDICES


class R467Catalog(R910Catalog):
    def _extend(self):
        super()._extend()
        self.r467_new = {}
        self.r467_excluded = Counter()
        for gid, (route, graphic, digest) in sorted(GROUPS.items()):
            lane = route[:2] if route[:2] in ('r4', 'r6', 'r7') else None
            if lane is None or digest not in self.records or self.records[digest]['options']:
                continue
            record = self.records[digest]
            require(graphic in record['graphics'] and gid in NAMED_GROUPS, 'R4/R6/R7 resource identity')
            _, _, count, _ = NAMED_GROUPS[gid]
            options = []
            for index in range(count):
                if index in R10_BOUNDED_INDICES.get(gid, ()):
                    self.r467_excluded['bounded'] += 1
                    continue
                plan = self.late.sequence(source='hf74', source_id=str(gid), graphic=graphic,
                                          spr_sha256=digest, sequence_index=index)
                if not plan['paths']:
                    self.r467_excluded['sentinel'] += 1
                    continue
                require(plan['scope'] == 'TW85_STRICT_GRAYSCALE_SEQUENCE', 'strict sequence')
                options.append(dict(source='tw85_'+lane, position=gid, name=' / '.join(record['names']),
                                    graphic=graphic, action=plan['action'], direction=plan['direction'],
                                    duration_raw=plan['duration_raw'], paths=tuple(plan['paths']),
                                    scope=plan['scope'], late_plan=plan))
            if not options:
                self.r467_excluded['no_strict_sequence'] += 1
                continue
            for i in range(len(options[0]['paths'])):
                self._late_frame(digest, options[0], i)
            record['options'].extend(options)
            self.r467_new[digest] = lane
        self.keys.sort(key=lambda h: (not bool(self.records[h]['options']), self.records[h]['names'], h))

    def frame(self, h, option, index):
        require(h in self.records, 'unknown resource')
        choices = self.records[h]['options']
        require(type(option) is int and 0 <= option < len(choices), 'option unavailable')
        o = choices[option]
        if o['source'] not in ('tw85_r4', 'tw85_r6', 'tw85_r7'):
            return super().frame(h, option, index)
        require(type(index) is int and 0 <= index < len(o['paths']), 'frame range')
        return self._late_frame(h, o, index)

    def summary(self):
        return dict(**super().summary(), added_r467_resources=dict(Counter(self.r467_new.values())),
                    r467_action_options=sum(len(self.records[h]['options']) for h in self.r467_new),
                    r467_first_sequence_frames=sum(len(self.records[h]['options'][0]['paths']) for h in self.r467_new),
                    r467_excluded_source_headers=dict(self.r467_excluded))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('r123', type=Path)
    p.add_argument('baseline', type=Path)
    p.add_argument('late_directory', type=Path)
    p.add_argument('--audit', action='store_true')
    a = p.parse_args()
    c = R467Catalog(a.r123, a.baseline, a.late_directory)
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
