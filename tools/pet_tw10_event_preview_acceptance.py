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
import tkinter as tk
import zipfile


PINS = {
    'bundle': '1ade279c33b7c1686bab39d8ea652c9df6efa79d1de742302405eeccc8285212',
    'original': '3a4854adaebef056332cdbd7b1dc1c130c571b11704e3f199f53d03aa31cba24',
    'native': '8637893990dbb51de57266c438b8fc71a8daf75f42e1d2209f4586af34975425',
}
GROUP = '0be2deee9bc390903efc8e6f5f600b4aaf3cac2f0ee140cdd4d590e2300d3ec9'


def verify_zip(path, digest):
    with path.open('rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == digest
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None


def native_compare(original, native):
    from stoneage_pet_preview_timing import Tw10FrameEvents
    with zipfile.ZipFile(original) as z:
        idx = z.read('source/data/spradrn_1.bin')
        spr = z.read('source/data/spr_1.bin')
    with zipfile.ZipFile(native) as z:
        raw = z.read('pet-tw10-native-replay.json')
    assert hashlib.sha256(raw).hexdigest() == '435756dfe574002f2231ec3a06041e94745b3a411351a9455ac2b3160685f42e'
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
        assert digest == c['segment_sha256']
        cursor = Tw10FrameEvents(f, t)
        events = [cursor.advance() for _ in range(len(f)+1)]
        assert cursor.advance() is None and cursor.ticks == c['source_countdown']
        assert len(events) == len(c['trace'])
        summary['cases'] += 1
        group = summary['per_group'].setdefault(str(c['graphic']), dict(positions=0, draw=0, invisible=0, sounds=0, markers=0, completions=0))
        for e, n, q in zip(events[:-1], c['trace'][:-1], c['queue_trace']):
            assert e['call'] == n['call'] == q['call'] and e['bitmap'] == n['bitmap'] == q['bitmap'] and e['index'] == n['index']-1
            assert e['draw'] == q['queued'] and e['sound_id'] == (n['sound'][0][0] if n['sound'] else None) and e['marker'] == (n['marker'] or None)
            for x in (summary, group):
                x['positions'] += 1
                x['draw' if e['draw'] else 'invisible'] += 1
                x['sounds'] += e['sound_id'] is not None
                x['markers'] += e['marker'] is not None
        assert events[-1] == {'kind': 'complete', 'call': c['calls']} and c['trace'][-1]['ret'] == 1
        summary['completions'] += 1; group['completions'] += 1
    assert (summary['cases'], summary['positions'], summary['invisible'], summary['sounds'], summary['markers'], summary['completions']) == (12, 83, 10, 19, 10, 12)
    return summary


def until(root, panel):
    def poll():
        if panel._pending is None:
            root.quit()
        else:
            root.after(5, poll)
    timer = root.after(2500, root.quit)
    root.after(5, poll); root.mainloop(); root.after_cancel(timer)
    assert panel._pending is None, panel.info.get()


def actual_ui(runtime, archive):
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
            assert ImageChops.difference(shot,expected.convert('RGB')).getbbox() is None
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
                assert p._pending == pending
                until(root,p)
                cursor = Tw10FrameEvents(frames,plan['duration_raw'])
                assert p.event_trace == [cursor.advance() for _ in range(9)]
                assert p.checked[before:] == [[d,i] for i in range(8)]
                assert p.event_trace[-1] == {'kind':'complete','call':49}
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
            assert len(p.event_trace)==1 and p._pending is None
            result['pause_stops_delayed_events'] = True
        finally:
            root.destroy()
        with tempfile.TemporaryDirectory() as tmp:
            session = ControlledRosterSession(json.loads((runtime/'roster-preview-input.json').read_bytes()),LocalFilesystemPersistenceStore(Path(tmp)))
            state = encode_persistent_state(session.player); session.save('before'); saved = session.store.load('before')
            root = tk.Tk(); root.geometry('+10+10')
            try:
                panel = make_window(root,session,{'tw10':assets},preview_ms=40,zoom=1,tw10_tick_ms=2); root.update()
                panel.select_slot(0); assert panel.plan['roster']['slot']==0
                panel.play_attack_events(); until(root,panel)
                assert panel.event_trace[-1]=={'kind':'complete','call':49}
                assert encode_persistent_state(session.player)==state and session.store.load('before')==saved
                session.save('after'); assert session.store.load('after')==saved
                result['roster_state_and_save_unchanged'] = True
                panel.play_attack_events(); old=panel.plan
                panel.refresh_roster(session.player,session.templates,session.bindings())
                assert panel._pending is None and panel.plan is None
                root.after(100,root.quit); root.mainloop(); assert len(panel.event_trace)==1
                try:
                    panel.assets.event_frames(old)
                except ValueError:
                    result['stale_roster_rejected'] = True
                else:
                    raise AssertionError('stale plan admitted')
                panel.select_slot(2); assert panel.plan['roster']['slot']==2
                panel.play_attack_events(); until(root,panel)
                assert panel.event_trace[-1]=={'kind':'complete','call':49}
                assert encode_persistent_state(session.player)==state
                result.update(distinct_owned_slots_previewed=2,cross_carrier_native_mapping_claimed=False)
            finally:
                root.destroy()
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('bundle','original','native','r123','write'):
        p.add_argument('--'+name,type=Path,required=True)
    a = p.parse_args()
    for name, digest in PINS.items():
        verify_zip(getattr(a,name),digest)
    with tempfile.TemporaryDirectory() as tmp:
        runtime = Path(tmp)
        with zipfile.ZipFile(a.bundle) as z:
            assert all(not PurePosixPath(n).is_absolute() and '..' not in PurePosixPath(n).parts for n in z.namelist())
            z.extractall(runtime)
        sys.path[:0] = [str(runtime/'tools'),str(runtime)]
        from stoneage_pet_roster_session_acceptance import verify_bundle
        verify_bundle(runtime)
        report = {'schema':'stoneage.pet.tw10.event-preview-acceptance.r1','native_compare':native_compare(a.original,a.native),'actual_ui':actual_ui(runtime,a.r123),'original_wall_clock_verified':False,'original_audio_output':False,'original_game_playback':False,'original_palette_verified':False,'official_pet_identity_verified':False}
    a.write.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print('TW10_EVENT_PREVIEW_ACCEPTANCE_PASS',report['native_compare']['cases'],report['actual_ui']['actual_framebuffer_event_positions'])


if __name__ == '__main__':
    main()
