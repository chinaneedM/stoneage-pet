# PET module runtime architecture R1

Status: **FOUNDATION CONTRACT / FIRST IMPLEMENTATION**. This is the agreed direction for getting the PET module running before deepening historical detail. It does not claim that the full desktop module or a distributable game is already complete.

## 1. Development order

1. Build the stable runtime and module boundaries.
2. Make one complete PET vertical slice launch and run on desktop.
3. Add remaining data, sources, actions and historical precision incrementally.
4. Integrate the completed PET module into the wider single-player world.
5. Continue NPC, equipment, map, quest and other modules only after the agreed module sequence.

Do not make all historical fields or every source archive a prerequisite for the first running PET module.

## 2. Existing shared foundation — reuse, do not rewrite

The shared repository already provides the engine-neutral base:

- `stoneage_singleplayer_domain.py`: persistent player, pet instances, skills, growth and inventory domain objects.
- `stoneage_local_runtime_core.py`: versioned bootstrap and local session boundary.
- `stoneage_local_runtime_session_coordinator.py`: authoritative local lifecycle, movement, interactions and save/continue coordination.
- `stoneage_singleplayer_persistence.py` and `stoneage_local_filesystem_persistence.py`: versioned pet/player serialization and durable local saves.
- `stoneage_local_application_facade.py`: renderer-neutral application commands and reads.

The PET repository already provides source-backed PET application commands, explicit versioned visual bindings, local visual catalogues and controlled roster/save/growth demonstrations.

**The missing piece is their single module host and stable presentation-facing API.** Existing catalogue windows and controlled roster fixtures are not, by themselves, the integrated game module or a packaged release.

## 3. Layer boundaries

```text
Desktop host (first runnable target)
  └── PET screens / presentation controller
        └── PetModuleRuntime (stable use-case API)
              ├── PetApplicationFacade
              │     └── LocalRuntimeSessionCoordinator
              │           └── shared domain / world / persistence
              ├── versioned pet-template repository
              ├── PC visual asset providers
              └── local save adapter

Content / evidence (read-only inputs)
  ├── pet model / appearance identity
  ├── version-specific pet records
  ├── source-qualified visual bindings
  └── acquisition / skill / growth evidence
```

The presentation adapter must never directly edit a `PetActor`, choose a graphic by name, calculate growth, or write save JSON. It sends commands through the module API and renders immutable snapshots/results. The same API can later serve a browser adapter without moving game rules into JavaScript.

## 4. Three identities that must remain separate

- **Pet model / appearance identity**: the reusable visual-model grouping used to count and render distinct appearances. A matching silhouette or name is not enough to assert official species identity; unresolved joins remain candidates.
- **Version record**: exact build/region/template/variant plus that version's name, stats, growth, skills and acquisition record. Never overwrite one release's values with another release's values.
- **Owned pet instance**: one player's persistent slot and current state. Two pets with the same model/template remain two independent owned instances with separate names, growth, skills and save state.

A model grouping does not create a canonical official species count. The source/version record remains authoritative for historical claims.

## 5. Visual and platform boundary

- Admit only explicitly listed official PC client carriers. A mobile game, mobile port or mobile-only pet is excluded, not retained as a fallback.
- A web page that happens to have a mobile layout is not a mobile game; classify by the underlying product and source content.
- Every runtime visual selection is explicit: source lane, source record ID, exact SPR SHA-256 and sequence index.
- Never auto-select a cross-carrier candidate. A missing/unsupported visual shows a neutral placeholder and a clear status; it does not borrow a mobile image.
- Visual plans, selected preview frames and private asset paths are transient presentation state, not player saves.
- Original timing, palette, anchor, animation-action semantics and official release identity can be refined after the first runnable vertical slice. Modern preview timing must remain labelled as modern.

## 6. First desktop vertical slice

The first useful desktop build should do the following end-to-end:

1. Start from one command and display a clear startup/configuration error if required local files are missing.
2. Open the PC-only pet catalogue and search by admitted name, source ID or graphic ID.
3. Select a record and display its detail and available source-qualified visual options.
4. Render a strict source frame and play/pause/step through an explicitly selected sequence.
5. Show an owned roster separately from the catalogue; duplicate owned slots remain distinct.
6. Save and reload the player/pet state through the shared persistence port.
7. Continue to run when some catalogue rows or animations are incomplete, using placeholders rather than blocking the whole module.

The first slice is a **desktop module host**, not a claim that every pet can already be naturally captured, trained, used in battle, or distributed as a final Windows game.

## 7. Build sequence and exit criteria

### A. Module foundation (current)

- Define the presentation-facing module API.
- Keep shared runtime authoritative and dependency direction one-way.
- Keep content/version records separate from owned instances.
- Pin the PC-only visual provider allowlist and explicit source bindings.
- Test duplicate slots, rejected commands, missing providers, save/load and stale visual binding refusal.

### B. Runnable catalogue and visual slice

- Add one desktop launcher and one window with catalogue, search, detail, source selection and animation controls.
- Reuse the existing verified catalog/asset loaders; do not reimplement their archive parsers.
- Start with the resources that can be strictly rendered. Mark incomplete rows; do not block launch.
- Run the actual window against owner-local PC packages; public CI uses synthetic pixels only.

### C. Owned roster and persistence

- Replace the current controlled-only roster window with a real save-backed roster screen.
- Keep each owned pet slot distinct, including duplicate models.
- Use the existing save schema and atomic filesystem store; never save UI or visual-provider state.
- Test close/reopen and save migration.

### D. Gameplay integration

- Connect the already implemented source-backed capture, selection, experience/growth and battle services through module commands.
- Add incomplete features as explicit disabled/unsupported states rather than guessed behavior.
- Refine original action selection and timing only when needed and supported by evidence.

### E. Historical refinement

- Continue missing PC resources, version differences, growth/skills/acquisition, exact palette, animation semantics and source audits without blocking A–C.
- Keep NPC locked until PET's agreed module milestone is reached.

## 8. Immediate next implementation task

Build the desktop host around `PetModuleRuntime`, first loading the verified PC-only catalogue and its strict preview subset. Then bind the actual owned roster and shared save port. Do not extend the historical audit queue unless a finding blocks the running slice or proves a PC/mobile admission error.
