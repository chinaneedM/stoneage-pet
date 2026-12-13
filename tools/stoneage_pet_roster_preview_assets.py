"""Explicit visual playback binding for the actual persistent pet roster.

A preview plan is revision-scoped, read-only and never stored in a game save.
A new roster snapshot invalidates all old plans. The source is explicit, not
automatically selected from a cross-carrier graphic candidate.
"""


class RuntimeRosterAssets:
    def __init__(self, atlas, *, source_version, player, templates, providers):
        if not set(providers) or not set(providers) <= {"tw10", "tw85_grid", "hf74"}:
            raise ValueError("invalid roster visual providers")
        self.atlas = atlas
        self.source_version = source_version
        self.providers = dict(providers)
        self.revision = 0
        self.replace_roster(player, templates)

    def replace_roster(self, player, templates):
        from stoneage_pet_offline_atlas import runtime_roster_visual_references

        refs = runtime_roster_visual_references(
            self.atlas, source_version=self.source_version, player=player,
            templates=templates)
        actors = {slot.value: actor for slot, actor in player.pets.items()}
        # Stage before publishing a new revision. An invalid roster does not
        # mutate the last valid snapshot.
        rows = {}
        for row in refs:
            actor = actors[row["slot"]]
            rows[row["slot"]] = {
                "slot": row["slot"], "default": row["default"],
                "reference": row["reference"],
                "name": str(actor.state.get("free_name") or actor.state.get("name") or ""),
                "level": actor.state.get("level"),
            }
        self._rows = rows
        self.revision += 1

    def roster(self):
        return [{"slot": row["slot"], "default": row["default"],
                 "name": row["name"], "level": row["level"],
                 "template_id": row["reference"]["template_id"],
                 "variant_id": row["reference"]["variant_id"],
                 "graphic_id": row["reference"]["graphic_id"]}
                for row in self._rows.values()]

    def sequence_for_slot(self, *, slot, source, source_id, spr_sha256, sequence_index):
        if type(slot) is not int or slot not in self._rows:
            raise ValueError("pet slot is not owned")
        if source not in self.providers:
            raise ValueError("explicit roster provider is unavailable")
        row = self._rows[slot]
        ref = row["reference"]
        plan = self.providers[source].runtime_sequence(
            self.atlas, ref, source=source, source_id=source_id,
            spr_sha256=spr_sha256, sequence_index=sequence_index)
        if ("roster" in plan or plan["graphic"] != ref["graphic_id"]
                or plan["source"] != source or plan["source_id"] != source_id
                or plan["spr_sha256"] != spr_sha256
                or plan["sequence_index"] != sequence_index):
            raise ValueError("provider returned inconsistent roster visual plan")
        return {**plan, "roster": {
            "slot": slot, "revision": self.revision, "default": row["default"],
            "template_id": ref["template_id"], "variant_id": ref["variant_id"],
            "name": row["name"], "level": row["level"],
        }}

    def _revalidate(self, plan):
        binding = plan["roster"]
        if binding["revision"] != self.revision:
            raise ValueError("stale roster preview plan")
        checked = self.sequence_for_slot(slot=binding["slot"],
            **{k: plan[k] for k in ("source", "source_id", "spr_sha256", "sequence_index")})
        if checked != plan:
            raise ValueError("roster preview plan changed")
        return {k: v for k, v in checked.items() if k != "roster"}

    def reselect_sequence(self, plan, sequence_index):
        self._revalidate(plan)
        return self.sequence_for_slot(slot=plan["roster"]["slot"], source=plan["source"],
            source_id=plan["source_id"], spr_sha256=plan["spr_sha256"],
            sequence_index=sequence_index)

    def event_frames(self, plan):
        checked = self._revalidate(plan)
        provider = self.providers[checked["source"]]
        if not hasattr(provider, "event_frames"):
            raise ValueError("no original-qualified event source")
        return provider.event_frames(checked)

    def read_frame(self, plan, index):
        checked = self._revalidate(plan)
        return self.providers[checked["source"]].read_frame(checked, index)
