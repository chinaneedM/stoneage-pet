"""Read-only actual round review over preserved same-bundle SPR/RD.

A selected frame sequence is a comparison sample, not the battle command's
original native action or direction. No auto selection or save modification.
"""
from tools.pet_battle_visual_handoff import owned_attack_events, _owned_snapshot, require

OPTION_KEYS=("record_index","segment_sha256","sequence_index")


class BattleRoundReview:
    def __init__(self,before_context,after_context,result,*,sprites,atlas,atlas_data,templates):
        from tools.pet_same_bundle_roster_preview import SameBundleRosterPreview
        self._round=(before_context,after_context,result)
        self._rows=owned_attack_events(*self._round)
        player=_owned_snapshot(*self._round)
        self.reader=SameBundleRosterPreview(sprites,atlas,atlas_data,player,templates)
        self.closed=False

    def events(self):
        require(not self.closed,"closed battle review")
        require(owned_attack_events(*self._round)==self._rows,"battle review identity changed")
        return self._rows

    def _event(self,sequence):
        require(type(sequence) is int,"explicit round event required")
        matches=tuple(row for row in self.events() if row.sequence==sequence)
        require(len(matches)==1,"no exact owned attack event")
        return matches[0]

    def options(self,sequence):
        row=self._event(sequence)
        return self.reader.sequence_options(row.owner_slot)

    def playback(self,sequence,choice,*,policy,allow_bounded=False):
        from tools.pet_indexed_framebuffer_preview import FramebufferPlayback
        row=self._event(sequence)
        require(type(choice) is dict and set(choice)==set(OPTION_KEYS)
                and type(allow_bounded) is bool,"explicit local sequence required")
        matches=[o for o in self.options(sequence)
                 if all(o[k]==choice[k] for k in OPTION_KEYS)]
        require(len(matches)==1,"local source option unavailable or ambiguous")
        plan=self.reader.sequence_for_slot(slot=row.owner_slot,allow_bounded=allow_bounded,**choice)
        require((plan.slot,plan.template_id,plan.variant_id,plan.graphic)==
                (row.owner_slot,row.template_id,row.variant_id,row.graphic_id),
                "local preview does not match owned attack identity")
        require(bool(plan.frames),"empty local animation")
        # Refuse an incomplete sample before opening its window. No automatic
        # substitution with another sequence, and bounded decode is opt-in.
        for i in range(len(plan.frames)):
            self.reader.read_frame(plan,i)
        playback=FramebufferPlayback(self.reader,plan,policy)
        playback.current()
        return row,playback

    def close(self):
        if not self.closed:
            self.closed=True
            # Invalidate previously obtained frame plans as well as selection.
            self.reader.revision+=1
            self._round=()


def comparison_label(row,plan):
    return (f"Round {row.turn} / event {row.sequence} | {row.participant_id}"
            f" | owned slot {row.owner_slot} / battle slot {row.battle_slot}"
            f" | target {row.target_slot}: HP {row.target_hp_before} → {row.target_hp_after}"
            f" | damage {row.damage}\n"
            f"Graphic {row.graphic_id} | selected record {plan.record_index}"
            f" / sequence {plan.sequence_index} | source action {plan.action}"
            f" / direction {plan.direction}\n"
            "Explicit same-bundle comparison only; native action mapping unverified.")


def open_comparison_window(root,row,playback):
    import tkinter as tk
    from tools.pet_framebuffer_window import FramebufferWindow
    plan=playback.plan
    require((plan.slot,plan.template_id,plan.variant_id,plan.graphic)==
            (row.owner_slot,row.template_id,row.variant_id,row.graphic_id)
            and row.native_action_code is None and row.native_direction is None
            and row.native_action_mapping_verified is False,"battle comparison identity mismatch")
    window=FramebufferWindow(root,playback)
    root.title("StoneAge PET — battle event / source comparison")
    window.battle_info=tk.StringVar(root,value=comparison_label(row,plan))
    tk.Label(root,textvariable=window.battle_info,justify="left",wraplength=740).pack(padx=4,pady=4)
    window.load()
    return window


class BattleRoundSelector:
    """Explicit event + exact sequence selection. No default action."""
    def __init__(self,root,review,*,policy,dialogs=None):
        import tkinter as tk
        from tkinter import ttk,messagebox
        self.root,self.review,self.policy=root,review,policy
        self.dialogs=messagebox if dialogs is None else dialogs
        self.child=None
        self.rows=review.events()
        self.choices=()
        self.closed=False
        root.title("StoneAge PET — read-only battle round")
        tk.Label(root,text="Source comparison only; original command/action mapping unverified").pack()
        self.event_box=ttk.Combobox(root,state="readonly",width=72,
            values=[f"Event {r.sequence} | {r.participant_id} | owned {r.owner_slot} / battle {r.battle_slot} | damage {r.damage}"
                    for r in self.rows])
        self.event_box.pack(padx=6,pady=4)
        self.event_box.bind("<<ComboboxSelected>>",self.choose_event)
        self.sequence_box=ttk.Combobox(root,state="readonly",width=72)
        self.sequence_box.pack(padx=6,pady=4)
        self.sequence_box.bind("<<ComboboxSelected>>",self.choose_sequence)
        self.bounded=tk.BooleanVar(root,value=False)
        self.bounded_box=tk.Checkbutton(root,text="Explicitly allow bounded decode",variable=self.bounded,
                                      command=self.choose_sequence)
        self.bounded_box.pack()
        self.status=tk.StringVar(root,value="Select event and exact source sequence")
        tk.Label(root,textvariable=self.status,wraplength=650).pack()
        self.open_button=tk.Button(root,text="Open comparison",state="disabled",command=self.open_preview)
        self.open_button.pack(pady=4)
        root.protocol("WM_DELETE_WINDOW",self.close)

    def close_child(self):
        child,self.child=self.child,None
        if child is not None and not child.closed:
            child.close()

    def choose_event(self,event=None):
        self.close_child()
        self.bounded.set(False)
        self.choices=()
        self.sequence_box.set("")
        self.sequence_box["values"]=()
        self.open_button.configure(state="disabled")
        i=self.event_box.current()
        if not 0<=i<len(self.rows):
            return
        try:
            self.choices=self.review.options(self.rows[i].sequence)
            self.sequence_box["values"]=[
                f"Record {o['record_index']} | sequence {o['sequence_index']} | action {o['action']}"
                f" / direction {o['direction']} | {o['frame_count']} frames"
                for o in self.choices]
            self.status.set(f"{len(self.choices)} source sequences; no automatic selection")
        except (ValueError,KeyError,OSError) as exc:
            self.status.set(str(exc))

    def choose_sequence(self,event=None):
        self.close_child()
        i,j=self.event_box.current(),self.sequence_box.current()
        ready=0<=i<len(self.rows) and 0<=j<len(self.choices) and self.choices[j]["frame_count"]>0
        self.open_button.configure(state="normal" if ready else "disabled")
        self.status.set("Explicit comparison sample selected" if ready else "Select a drawable source sequence")

    def open_preview(self):
        import tkinter as tk
        self.close_child()
        i,j=self.event_box.current(),self.sequence_box.current()
        if not (0<=i<len(self.rows) and 0<=j<len(self.choices)):
            return
        top=None
        try:
            row,playback=self.review.playback(self.rows[i].sequence,
                {k:self.choices[j][k] for k in OPTION_KEYS},policy=self.policy,
                allow_bounded=self.bounded.get())
            top=tk.Toplevel(self.root)
            self.child=open_comparison_window(top,row,playback)
            top.protocol("WM_DELETE_WINDOW",self.close_child)
        except (ValueError,KeyError,OSError,tk.TclError) as exc:
            self.close_child()
            if top is not None and top.winfo_exists():
                top.destroy()
            self.status.set(str(exc))
            self.dialogs.showerror("Battle comparison",str(exc),parent=self.root)

    def close(self):
        if not self.closed:
            self.close_child()
            self.review.close()
            self.closed=True
            self.root.destroy()
