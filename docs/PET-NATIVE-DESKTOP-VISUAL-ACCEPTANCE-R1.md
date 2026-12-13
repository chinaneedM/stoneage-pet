# Native desktop visual acceptance R1

The owner approved independent desktop verification on 2026-12-13. This PET implementation separates five kinds of evidence: original source/identity, private package integrity, decoded pixels, displayed framebuffer and interactive event-loop behavior, and original game semantics. A success in one is not a substitute for another.

- Native Tk preview reads the existing verified R123 ZIP locally through the private loader. No original image bytes are stored in public Git or CI.
- Explicit source position, graphic ID, exact SPR digest and sequence index are required. TW10 full source sequence and TW85 stored preview are separate scopes.
- The modern preview interval (default 160 ms), center placement and integer zoom are testing choices, not evidence of original timing, offsets, scale or palette.
- Local private asset verification compares actual native window pixels with independently decoded/composited source images and exercises play, pause, wrap and source direction selection. Record the exact package digest, code blob and tested sequences. A virtual display is a native-rendering test environment, not a Windows desktop release.
- CI uses synthetic pixels and Xvfb, with separate native framebuffer and event-loop checks. No private assets, original game semantics or browser acceptance are inferred from CI.
- Windows user-facing distribution, in-game placement, original timing/palette, wider motion coverage and actual browser checks remain separate acceptance steps. Do not weaken the security settings of the user's browser.
- Apply this layered approach when later modules need visual or interactive acceptance; PET remains active and NPC stays locked.

## Private preview command

With Python 3.12+ and Tk installed locally, run from the PET checkout:

```sh
python tools/stoneage_pet_desktop_preview.py /path/to/StoneAge-PET-R123-WAYI-Events.zip --source tw10 --source-id PET-000048 --graphic 100297 --spr-sha256 0be2deee9bc390903efc8e6f5f600b4aaf3cac2f0ee140cdd4d590e2300d3ec9
```

Use Previous / Next, Play / Pause and Select sequence. The status shows raw source duration and the independent modern preview interval. This is a developer acceptance utility, not the integrated game or a packaged Windows executable.

## Six residual TW85 motion providers

The desktop utility also accepts an owner-local directory containing the pinned R5/R10 splits. For group 414 (graphic 100451):

```sh
python tools/stoneage_pet_desktop_preview.py /path/to/private-splits --source hf74 --source-id 414 --graphic 100451 --spr-sha256 01b99009142ed6ddecdc467a324ee89b4ea5b28dfe7a8b488b8dee8a3c0d6df6
```

Six admitted groups: 15, 18, 364, 395, 414, 417. The R4-derived route requires R5 Part 1 and Part 4; the R10 route requires R10 Index and Assets 1. Each archive is SHA-256/length pinned and opened only when needed. Display remains a grayscale index preview. Group 364 sequence 0 contains the historically bounded canvas; it is refused unless `--allow-bounded` is given. Original timing, palette, offsets and mixed25 deployment identity remain unverified.

## Candidate color and roster binding

The six admitted late motion groups also have existing P-mode color-preview PNGs in the same pinned R5/R10 asset splits. The optional `--color-preview` flag verifies the existing source palette receipt, exact per-PNG digest, dimensions, the full 256-entry candidate PNG palette digest and index-zero transparency. Keep the grayscale path and bounded opt-in policy. The candidate conversion uses row reversal; native client palette, orientation, timing and anchors are not established by this preview. Raw sequence duration and frame fields are preserved, not assigned unproven engine semantics.

For a running application, construct `RuntimeRosterAssets(atlas, source_version="recovered25", player=player, templates=templates, providers=...)` with the existing real persistent player and version-qualified templates. Then construct `RosterDesktopPreview(root, assets, bindings)` with explicit source, source_id, spr_sha256 and sequence_index for each slot. Identical models do not collapse owned slots. After capture, removal, growth or save restore, call `refresh_roster(player, templates, bindings)`; it invalidates older plans, pauses playback, clears the old image and rebuilds the slot buttons. No chosen source or visual plan is written to saves. This is an integration boundary, not a full game loop, Windows package or automatic historical identity determination.

## Controlled roster session and owner-local acceptance

From a PET checkout and the exact sparse archive checkout specified in `imports/active-atlas-dependencies-r1.json`, run:

```sh
python tools/replay_pinned_atlas.py --archive /path/to/exact-archive --export-preview-runtime /path/to/new-preview-runtime
```

The new directory contains only already-public pinned Python code and a compact two-graphic atlas projection. It includes a manifest of per-file SHA-256 and Git blob digests. The projection is checked against the full verified atlas for both admitted templates. No image package, save file or private locator is exported. Use Python 3.12+ with Tk (and Pillow for the optional verifier):

```sh
cd /path/to/new-preview-runtime
python tools/stoneage_pet_roster_session.py --inputs roster-preview-input.json --r123 /path/to/R123.zip --splits /path/to/private-splits --save-directory /path/to/new-isolated-fixture-saves
python tools/stoneage_pet_roster_session_acceptance.py --r123 /path/to/R123.zip --splits /path/to/private-splits --output /path/to/new-acceptance.json
```

On Linux the automated framebuffer verifier can be run under `xvfb-run -a -s '-screen 0 1280x800x24'`. On any host this is a developer fixture, not a packaged release. The three controlled owned actors are derived from two exact numeric source templates; names, selected fixture AI and birth draws are explicit test inputs. Two +1 EXP awards exercise the attested 2 then 6 thresholds for template 113; no later thresholds are extrapolated. The add/remove helper buttons are controlled operations, not natural capture or rebirth. Only an isolated fixture save directory should be used. The native acceptance program uses temporary saves and emits only hashes and state-transition evidence, never screenshots or raw pixels. Real private playback remains distinct from CI synthetic assets and from original native engine timing, palette, deployment identity, and game flow.

## R101 source-qualified timing and presentation events

The pinned original TW1 selector R101 receipt (Git blob `4623037e3ef703ae7bf81acc9a5ba35eaa587517`) establishes positive-frame countdown `max(1, duration // (16 * frame_count))`, with the zero-frame arithmetic boundary preserved for the helper but not playable. The desktop defaults to a modern fixed interval. An explicit `--tw10-tick-ms 20` chooses a modern illustrative tick scale for TW10 sequences only; 20 is not an authenticated original tick duration. TW85 and unknown scopes retain fixed timing. The local verifier can exercise the same option. Source state-transition presentation reports owned-slot additions/removals/changes and ordered actual battle events, not a mapping from battle commands to SPR animation codes. The existing source lifecycle may emit a separate observed-event receipt while retaining the original R5 result. Controlled eligibility and RNG remain labeled; no new native historical gameplay claim.

## Expanded R4 named full-motion provider

The same pinned R5 Part 1 and Part 4 archives support 27 additional named hf74 groups (2,451 sequence records, 17,370 ordered frame occurrences, 7,413 distinct gray PNG paths plus 7,413 matching candidate-color paths). The provider checks the complete source sequence census and exact graphic/group/SPR identity against the public hf74 index. Runtime selection additionally requires the reference's actual named atlas row to identify that exact group and digest. Three groups contain only one sequence in the source; no synthetic direction or action is added. A complete stored group is not an official released species or proof of original runtime semantics. Use the existing desktop hf74 source selector, or replay the batch locally from the exported public runtime:

```sh
python -B tools/stoneage_pet_r4_motion_acceptance.py --splits /path/to/private-splits --native --output /path/to/new-r4-acceptance.json
```

Omit `--native` for a headless private sequence/image replay. The optional native test requires Tk, Pillow and a display; only digests are emitted, never private screenshots. TW85 timing and native palette remain unverified. The candidate-color conversion keeps the recorded indexed-pixel transform. No mixed or bounded sequence is admitted in these 27 named R4 groups.
