"""Read-only, in-memory receipt of the controlled #786 settlements.

IDs come from the producer, never from arrival order, damage, or content.
A full run also contains two pairs of post-rebirth settlements.
The inbox has no engine, persistence or playback dependencies.
"""
from dataclasses import dataclass
import json
from threading import Lock
from types import MappingProxyType
from uuid import UUID, uuid4


_TRIAL = "pet-source-lifecycle.json#/independent_pet_participation/modes/"
_STREAM = "pet-source-presentation-events.json#/"
SOURCES = MappingProxyType({
    ("independent", 1): _TRIAL + "independent/transition",
    ("mounted_only", 1): _TRIAL + "mounted_only/transition",
    ("progression", 1): _STREAM + "2",
    ("progression", 2): _STREAM + "3",
})


# The four primary paths still address the original report and HTML.
# The other four #786 paths contain growth summaries, not action lists.
POST_REBIRTH = MappingProxyType({
    (branch, number): f"pet-source-lifecycle.json#/{path}/battles/{number - 1}"
    for branch, path in (("rebirth", "post_rebirth_growth"),
                         ("completion", "completion_reward_progression/post_rebirth_growth"))
    for number in (1, 2)
})
ALL_KEYS = (*SOURCES, *POST_REBIRTH)


@dataclass(frozen=True, slots=True)
class SettlementNotice:
    run: UUID
    branch: str
    number: int
    payload: bytes

    @classmethod
    def capture(cls, run, branch, number, transition):
        return cls(run, branch, number, json.dumps(
            transition, allow_nan=False, sort_keys=True, separators=(",", ":")).encode())

    def __post_init__(self):
        if (type(self.run) is not UUID or type(self.branch) is not str
                or type(self.number) is not int or (self.branch, self.number) not in ALL_KEYS
                or type(self.payload) is not bytes):
            raise ValueError("unknown settlement identity or mutable payload")
        t = self.transition()
        if (type(t) is not dict or t.get("phase") != "battle_settled"
                or "native_action_code" not in t or t["native_action_code"] is not None
                or t.get("native_action_mapping_verified") is not False):
            raise ValueError("not a source-qualified settlement")
        events = t.get("battle_events")
        if (type(events) is not list or not events or
                any(type(e) is not dict or type(e.get("sequence")) is not int
                    or e["sequence"] != i for i, e in enumerate(events))):
            raise ValueError("missing, duplicate or misordered event sequence")

    def transition(self):
        """A fresh projection on every read. No reference to the producing session."""
        return json.loads(self.payload)

    @property
    def key(self):
        return (self.run, self.branch, self.number)

    @property
    def event_keys(self):
        return tuple((*self.key, e["sequence"]) for e in self.transition()["battle_events"])


class SettlementInbox:
    """Admit whole batches atomically. Keep at most eight, including closed branches."""

    def __init__(self, run=None):
        if run is not None and type(run) is not UUID:
            raise ValueError("expected a run UUID")
        self._run = uuid4() if run is None else run
        self._closed = set()
        self._accepted = {}
        self._lock = Lock()

    @property
    def run(self):
        return self._run

    def receive(self, notice):
        if type(notice) is not SettlementNotice:
            raise TypeError("expected an immutable settlement notice")
        with self._lock:
            if notice.run != self.run:
                return "foreign_run"
            if notice.branch in self._closed:
                return "closed"
            key = (notice.branch, notice.number)
            prior = self._accepted.get(key)
            if prior is not None:
                if prior.payload != notice.payload:
                    raise ValueError("conflicting settlement at an existing ID")
                return "duplicate"
            if notice.number > 1 and (notice.branch, notice.number - 1) not in self._accepted:
                raise ValueError("missing preceding settlement")
            self._accepted[key] = notice
            return "accepted"

    def close(self, branch):
        """Cancel or finish one branch after reload. A new run needs a fresh inbox."""
        if (branch, 1) not in ALL_KEYS:
            raise ValueError("unknown settlement branch")
        with self._lock:
            self._closed.add(branch)

    def snapshot(self):
        with self._lock:
            return tuple(self._accepted[k] for k in ALL_KEYS if k in self._accepted)
