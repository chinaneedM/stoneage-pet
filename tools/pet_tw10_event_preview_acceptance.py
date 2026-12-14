"""Owner-local replay of the #793 event preview, using admitted private inputs.

Requires Tk, Pillow and an actual or virtual display. Writes derived counts
only; no private images, sound, original code, or game saves are published.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import struct
import sys
import tempfile
import zipfile


PINS = {
    'bundle': '1ade279c33b7c1686bab39d8ea652c9df6efa79d1de742302405eeccc8285212',
    'original': '3a4854adaebef056332cdbd7b1dc1c130c571b11704e3f199f53d03aa31cba24',
    'native': '8637893990dbb51de57266c438b8fc71a8daf75f42e1d2209f4586af34975425',
}
GROUP = '0be2deee9bc390903efc8e6f5f600b4aaf3cac2f0ee140cdd4d590e2300d3ec9'


# Exact public #794 observation for the pinned #793 bundle. A new result
# requires review, never silent replacement of the accepted baseline.
REPORT_SHA256 = '1667ff5e414adf204be982c72ff33edd16fe7a5b3f0afc2d8bd4fa847c3379b7'


def require(condition, detail):
    """All acceptance conditions must still run under python -O."""
    if not condition:
        raise ValueError(detail)


def checked_report(report):
    data = (json.dumps(report, sort_keys=True, indent=2) + '\n').encode()
    require(hashlib.sha256(data).hexdigest() == REPORT_SHA256,
            'result differs from the pinned #794 observation')
    return data


def verify_zip(path, digest):
    with path.open('rb') as f:
        require(hashlib.file_digest(f, 'sha256').hexdigest() == digest,
                f'{path.name} SHA-256 mismatch')
    with zipfile.ZipFile(path) as z:
        require(z.testzip() is None, f'{path.name} CRC mismatch')


def compare_case(events, case):
    """Validate every position and the single terminal call before counting."""
    trace, queue = case['trace'], case['queue_trace']
    count = case['selected_positions']
    require(count > 0 and len(events) == len(trace) == count + 1
            and len(queue) == count, 'incomplete or extra trace positions')
    for i, (event, frame, draw) in enumerate(zip(events[:-1], trace[:-1], queue, strict=True)):
        require(event['kind'] == 'frame' and frame['ret'] == 0
                and event['index'] == i == frame['index'] - 1
                and event['call'] == frame['call'] == draw['call'] == 1 + i * case['source_countdown']
                and event['bitmap'] == frame['bitmap'] == draw['bitmap'],
                f'frame or call mismatch at position {i}')
        require(event['draw'] is draw['queued'] and draw['queued'] is (draw['entry'] is not None)
                and len(frame['sound']) == int(event['sound_id'] is not None)
                and event['sound_id'] == (frame['sound'][0][0] if frame['sound'] else None)
                and event['marker'] == (frame['marker'] or None),
                f'draw, sound or marker mismatch at position {i}')
    require(events[-1] == {'kind': 'complete', 'call': case['calls']}
            and trace[-1]['call'] == case['calls'] == 1 + count * case['source_countdown']
            and trace[-1]['ret'] == 1, 'wrong terminal call')


def native_compare(original, native):
    from stoneage_pet_preview_timing import Tw10FrameEvents
    with zipfile.ZipFile(original) as z:
        idx = z.read('source/data/spradrn_1.bin')
        spr = z.read('source/data/spr_1.bin')
    with zipfile.ZipFile(native) as z:
        raw = z.read('pet-tw10-native-replay.json')
    require(hashlib.sha256(raw).hexdigest() == '435756dfe574002f2231ec3a06041e94745b3a411351a9455ac2b3160685f42e', 'native report SHA-256 mismatch')
    j = json.loads(raw)
    records = {}
    for g, off, n in struct.iter_unpack('<IIH2x', idx):
        if g not in (100102, 100297, 100410):
            continue
        for i in range(n):
            start = off
            d, a, t, c = struct.unpack_from('<HHII', spr, off); off += 12
            f = list(struct.iter_unpack('<IhhH', spr[off:off+10*c])); off += 10*c
            records[g, i] = (t, f, hashlib.sha256(spr[start:off]).hexdigest())
    summary = dict(cases=0, positions=0, sounds=0, markers=0, draw=0, invisible=0, completions=0, per_group={})
    for c in j['cases']:
        if c['once'] != 1 or c['speed_override']:
            continue
        t, f, digest = records[c['graphic'], c['selected_sequence']]
        require(digest == c['segment_sha256'], 'source segment mismatch')
        cursor = Tw10FrameEvents(f, t)
        events = [cursor.advance() for _ in range(len(f)+1)]
        require(cursor.advance() is None and cursor.ticks == c['source_countdown'], 'countdown or repeated completion')
        compare_case(events, c)
        summary['cases'] += 1
        group = summary['per_group'].setdefault(str(c['graphic']), dict(positions=0, draw=0, invisible=0, sounds=0, markers=0, completions=0))
        for e in events[:-1]:
            for x in (summary, group):
                x['positions'] += 1
                x['draw' if e['draw'] else 'invisible'] += 1
                x['sounds'] += e['sound_id'] is not None
                x['markers'] += e['marker'] is not None
        summary['completions'] += 1; group['completions'] += 1
    require((summary['cases'], summary['positions'], summary['invisible'], summary['sounds'], summary['markers'], summary['completions']) == (12, 83, 10, 19, 10, 12), 'unexpected case totals')
    return summary


def until(root, panel):
    def poll():
        if panel._pending is None:
            root.quit()
        else:
            root.after(5, poll)
    timer = root.after(2500, root.quit)
    root.after(5, poll); root.mainloop(); root.after_cancel(timer)
    require(panel._pending is None, panel.info.get())


def actual_ui(runtime, archive):
    import tkinter as tk
    from PIL import Image, ImageGrab, ImageChops
    from stoneage_pet_desktop_preview import DesktopPreview
    from stoneage_pet_private_assets import R123Assets
    from stoneage_pet_roster_session import ControlledRosterSession, make_window
    from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
    from tools.stoneage_singleplayer_persistence import encode_persistent_state
    from stoneage_pet_preview_timing import Tw10FrameEvents

    class CheckedPreview(DesktopPreview):
        def __init__(self, *a, **k):
            self.checked = []
            super().__init__(*a, **k)
        def _show(self, plan, index, photo):
            super()._show(plan, index, photo)
            self.root.update_idletasks()
            x, y = self.canvas.winfo_rootx(), self.canvas.winfo_rooty()
            shot = ImageGrab.grab(bbox=(x,y,x+640,y+480)).convert('RGB')
            source = Image.open(io.BytesIO(self.assets.read_frame(plan,index))).convert('RGBA')
            expected = Image.new('RGBA',(640,480),'#243648')
            expected.alpha_composite(source,(320-source.width//2,240-source.height//2))
            require(ImageChops.difference(shot,expected.convert('RGB')).getbbox() is None, 'framebuffer mismatch')
            self.checked.append([plan['direction'],index])

    args = dict(source='tw10',source_id='PET-000048',graphic=100297,spr_sha256=GROUP)
    result = {}
    with R123Assets(archive) as assets:
        root = tk.Tk(); root.geometry('+10+10'); root.update()
        try:
            p = CheckedPreview(root,assets,preview_ms=40,zoom=1,tw10_tick_ms=2); root.update()
            all_events = []
            for d in range(8):
                plan = assets.sequence(**args,sequence_index=d*7)
                frames = assets.event_frames(plan); p.load(plan); before = len(p.checked)
                p.play_attack_events(); pending = p._pending; p.play_attack_events()
                require(p._pending == pending, 'duplicate play changed pending timer')
                until(root,p)
                cursor = Tw10FrameEvents(frames,plan['duration_raw'])
                require(p.event_trace == [cursor.advance() for _ in range(9)], 'playback trace mismatch')
                require(p.checked[before:] == [[d,i] for i in range(8)], 'frame order mismatch')
                require(p.event_trace[-1] == {'kind':'complete','call':49}, 'completion mismatch')
                all_events.extend(p.event_trace)
            result.update(directions=8,actual_framebuffer_event_positions=64,actual_framebuffer_total_including_load=len(p.checked),sounds=sum(e.get('sound_id') is not None for e in all_events),markers=sum(e.get('marker') is not None for e in all_events),completions=sum(e['kind']=='complete' for e in all_events),user_tick_ms=2,interval_ms=p.timing['interval_ms'])
            refused = 0
            for bad in (assets.sequence(**args,sequence_index=1),{**p.plan,'duration_raw':801},{**p.plan,'source_id':'unknown'}):
                try:
                    assets.event_frames(bad)
                except ValueError:
                    refused += 1
                else:
                    raise AssertionError('incorrect binding admitted')
            result['bad_bindings_refused'] = refused
            p.play_attack_events(); p.pause(); root.after(100,root.quit); root.mainloop()
            require(len(p.event_trace)==1 and p._pending is None, 'event arrived after pause')
            result['pause_stops_delayed_events'] = True
        finally:
            root.destroy()
        with tempfile.TemporaryDirectory() as tmp:
            session = ControlledRosterSession(json.loads((runtime/'roster-preview-input.json').read_bytes()),LocalFilesystemPersistenceStore(Path(tmp)))
            state = encode_persistent_state(session.player); session.save('before'); saved = session.store.load('before')
            root = tk.Tk(); root.geometry('+10+10')
            try:
                panel = make_window(root,session,{'tw10':assets},preview_ms=40,zoom=1,tw10_tick_ms=2); root.update()
                panel.select_slot(0)
                require(panel.plan['roster']['slot']==0, 'wrong first slot')
                panel.play_attack_events(); until(root,panel)
                require(panel.event_trace[-1]=={'kind':'complete','call':49}, 'first slot completion mismatch')
                require(encode_persistent_state(session.player)==state and session.store.load('before')==saved, 'player or prior save mutated')
                session.save('after')
                require(session.store.load('after')==saved, 'new save differs')
                result['roster_state_and_save_unchanged'] = True
                panel.play_attack_events(); old=panel.plan
                panel.refresh_roster(session.player,session.templates,session.bindings())
                require(panel._pending is None and panel.plan is None, 'roster refresh retained live work')
                root.after(100,root.quit)
                root.mainloop()
                require(len(panel.event_trace)==1, 'event arrived after roster refresh')
                try:
                    panel.assets.event_frames(old)
                except ValueError:
                    result['stale_roster_rejected'] = True
                else:
                    raise AssertionError('stale plan admitted')
                panel.select_slot(2)
                require(panel.plan['roster']['slot']==2, 'wrong second slot')
                panel.play_attack_events(); until(root,panel)
                require(panel.event_trace[-1]=={'kind':'complete','call':49}, 'second slot completion mismatch')
                require(encode_persistent_state(session.player)==state, 'second slot mutated player')
                result.update(distinct_owned_slots_previewed=2,cross_carrier_native_mapping_claimed=False)
            finally:
                root.destroy()
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('bundle','original','native','r123','write'):
        p.add_argument('--'+name,type=Path,required=True)
    a = p.parse_args()
    for source in (a.bundle, a.original, a.native, a.r123):
        if a.write.exists() and a.write.samefile(source):
            p.error('report path aliases an input archive')
    for name, digest in PINS.items():
        verify_zip(getattr(a,name),digest)
    with tempfile.TemporaryDirectory() as tmp:
        runtime = Path(tmp)
        with zipfile.ZipFile(a.bundle) as z:
            require(all(not PurePosixPath(n).is_absolute() and '..' not in PurePosixPath(n).parts for n in z.namelist()), 'invalid bundle path')
            z.extractall(runtime)
        sys.path[:0] = [str(runtime/'tools'),str(runtime)]
        from stoneage_pet_roster_session_acceptance import verify_bundle
        verify_bundle(runtime)
        report = {'schema':'stoneage.pet.tw10.event-preview-acceptance.r1','native_compare':native_compare(a.original,a.native),'actual_ui':actual_ui(runtime,a.r123),'original_wall_clock_verified':False,'original_audio_output':False,'original_game_playback':False,'original_palette_verified':False,'official_pet_identity_verified':False}
    a.write.write_bytes(checked_report(report))
    print('TW10_EVENT_PREVIEW_ACCEPTANCE_PASS',report['native_compare']['cases'],report['actual_ui']['actual_framebuffer_event_positions'])


if __name__ == '__main__':
    main()
