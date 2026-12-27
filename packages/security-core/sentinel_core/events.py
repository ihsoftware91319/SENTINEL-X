"""Turns findings into events, and events into incidents.

The backend and the agent each keep their own history. Both use these functions, so the same thing
seen by both is one event with one fingerprint, and both join the same events into an incident.
"""

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import Protocol, TypeVar

from .kinds import ThreatLevel
from .rules import Finding, Lists, evaluate

# A computer that floods the list with findings must not fill the disk or hide the first ones.
MAX_OPEN_PER_DEVICE = 500
MAX_SEEN = 20
LEVELS = list(ThreatLevel)  # The most serious first.
# Everything that the attack drill of the agent makes carries this in its name.
DRILL_MARK = "sentinel-x-drill"


@dataclass
class Found:
    """One distinct finding, with what its repeats in the same list add."""

    rule: str
    finding: Finding
    seen: list[str] = field(default_factory=list)
    subjects: list[str] = field(default_factory=list)


def fingerprint(rule: str, finding: Finding) -> str:
    return hashlib.sha256(json.dumps([rule, *finding.identity]).encode()).hexdigest()


def merge(old: Iterable[str], new: Iterable[str]) -> list[str]:
    """Always a new list, because SQLAlchemy does not notice changes inside a JSON value."""
    return list(dict.fromkeys([*old, *new]))[:MAX_SEEN]


def labelled(finding: Finding) -> Finding:
    """Says so when a finding is about something that the attack drill made.

    Only the words change. Level and alert stay, because malware could use the same name.
    """
    said = [finding.title, finding.seen or "", *(value for _, value in finding.facts)]
    if not any(DRILL_MARK in text.lower() for text in said):
        return finding
    return replace(
        finding, title=f"Drill: {finding.title}",
        action="If you ran the attack drill of SENTINEL X at that time, mark this as expected. "
        f"If you did not, take it seriously. {finding.action}",
    )  # fmt: skip


def gather(kind: str, lists: Lists, only: str | None = None) -> dict[str, Found]:
    """What the rules find in a list, by fingerprint. `only` limits it to one rule."""
    out: dict[str, Found] = {}
    for rule, finding in evaluate(kind, lists):
        if only and rule != only:
            continue
        finding = labelled(finding)
        f = out.setdefault(fingerprint(rule, finding), Found(rule, finding))
        f.seen += [finding.seen] if finding.seen else []
        f.subjects += finding.subjects
    return out


class Joinable(Protocol):
    id: int
    level: str
    title: str
    subjects: list[str]


E = TypeVar("E", bound=Joinable)


def _connected(events: Sequence[E]) -> list[list[E]]:
    """Groups in which every event shares a subject with at least one other."""
    by_subject: dict[str, list[E]] = defaultdict(list)
    for e in events:
        for s in e.subjects:
            by_subject[s].append(e)
    groups, done = [], set()
    for start in events:
        if start.id in done:
            continue
        done.add(start.id)
        group, waiting = [], [start]
        while waiting:
            e = waiting.pop()
            group.append(e)
            for s in e.subjects:
                for other in by_subject.pop(s, []):
                    if other.id not in done:
                        done.add(other.id)
                        waiting.append(other)
        groups.append(group)
    return groups


def join(events: Sequence[E], member: dict[int, int]) -> list[tuple[int | None, list[E]]]:
    """Which open events to add to which incident. None stands for a new incident.

    Happening at the same time is not used. All findings of a first report arrive together, so time
    would tie unrelated things to each other. Merely unusual events do not make an incident by
    themselves, however many there are.
    """
    out = []
    for related in _connected(events):
        new = [e for e in related if e.id not in member]
        if not new or len(related) < 2 or all(e.level == ThreatLevel.UNUSUAL for e in related):
            continue
        existing = [member[e.id] for e in related if e.id in member]
        out.append((min(existing) if existing else None, new))
    return out


def incident_title(events: Sequence[Joinable]) -> str:
    """The most serious event names the incident, and the oldest of those if there are several."""
    lead = min(events, key=lambda e: (LEVELS.index(ThreatLevel(e.level)), e.id))
    others = len(events) - 1
    if not others:
        return lead.title
    return f"{lead.title}, and {others} related {'event' if others == 1 else 'events'}"
