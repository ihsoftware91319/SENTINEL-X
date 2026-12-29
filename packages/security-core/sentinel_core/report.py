"""A security report as one file that needs nothing else: no internet, no script, no other file.

The dashboard and a computer on its own both write it with this, each from what it has recorded.
Nothing is judged here. What was not checked or not known stands in the report like everything else.
"""

import base64
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from functools import cache
from html import escape
from importlib.resources import files
from typing import Any

from .kinds import EvidenceClass, ThreatLevel


class EntryKind(StrEnum):
    FOUND = "found"
    CHANGED = "changed"
    DECIDED = "decided"
    # Sign-ins to the dashboard, and devices that came or went.
    SYSTEM = "system"


@dataclass(frozen=True)
class Entry:
    """One recorded thing."""

    at: datetime
    kind: EntryKind
    title: str
    device: str = ""
    detail: str = ""
    level: str | None = None
    evidence: str | None = None
    # When only a span is known, it happened after `since` and no later than `at`.
    since: datetime | None = None


@dataclass(frozen=True)
class Waiting:
    """A finding that the owner has not judged yet."""

    title: str
    level: str
    evidence: str
    device: str
    first_at: datetime
    last_at: datetime
    reason: str
    action: str
    facts: Sequence[tuple[str, str]] = ()


@dataclass(frozen=True)
class Line:
    label: str
    value: str
    # ok, warn, bad or unknown. Only what was really checked is ok.
    state: str = "unknown"


@dataclass(frozen=True)
class Node:
    name: str
    about: str
    lines: Sequence[Line] = ()


@dataclass(frozen=True)
class Silence:
    """A time in which a device did not report. It says nothing about the reason."""

    device: str
    start: datetime
    end: datetime


@dataclass(frozen=True)
class Report:
    start: datetime
    end: datetime
    made_by: str
    nodes: Sequence[Node] = ()
    waiting: Sequence[Waiting] = ()
    entries: Sequence[Entry] = ()
    # Who used the camera, microphone or location: what, by which program, when.
    uses: Sequence[tuple[str, str, datetime]] = ()
    silences: Sequence[Silence] = ()
    # Before this moment nobody knows whether a device was silent. None when nothing is known.
    silences_from: datetime | None = None
    gaps: Sequence[str] = ()
    # What this report cannot contain, because whoever made it does not record it.
    limits: Sequence[str] = field(default_factory=tuple)
    # Something was checked at all. Without it, "nothing found" would be a lie.
    checked: bool = True


LEVEL = {
    ThreatLevel.MALICIOUS: "Known malicious", ThreatLevel.SUSPICIOUS: "Suspicious",
    ThreatLevel.UNUSUAL: "Unusual",
}  # fmt: skip
SOURCE = {
    EvidenceClass.REAL_OBSERVATION: "Real observation",
    EvidenceClass.EXTERNAL_INTEL: "External intelligence",
    EvidenceClass.INFERRED: "Inferred from real data", EvidenceClass.DEMO: "Demo data",
}  # fmt: skip
_KIND = {
    EntryKind.FOUND: "Found", EntryKind.CHANGED: "Changed", EntryKind.DECIDED: "Decided",
    EntryKind.SYSTEM: "Access",
}  # fmt: skip
MAX_PER_DAY = 14


def _e(text: object) -> str:
    """Names come from outside. Invisible characters could turn the order of the letters around."""
    return escape("".join(c if c.isprintable() else " " for c in str(text)))


def protection(defender: Mapping[str, Any], firewall: Mapping[str, Any]) -> list[Line]:
    """A Windows computer's own protection, in words. What was not read stays unknown."""
    on, other = defender.get("realtime_enabled"), str(defender.get("running_mode") or "")
    if on is False and "passive" in other.lower():
        antivirus = Line("Antivirus", "Another one is in charge", "ok")
    else:
        antivirus = flag("Antivirus", on, "On", "Off", "bad")
    age = defender.get("signature_age_days")
    fresh = Line("Virus list", "Not checked")
    if isinstance(age, int):
        said = "From today" if age == 0 else f"{plural(age, 'day')} old"
        fresh = Line("Virus list", said, "warn" if age > 7 else "ok")
    profiles = firewall.get("profiles")
    states = dict(profiles) if isinstance(profiles, dict) else {}
    off = [name for name, state in states.items() if state is False]
    walls = Line("Firewall", "Not checked")
    if states:
        walls = Line(
            "Firewall", f"Off for {', '.join(off)}" if off else "On", "bad" if off else "ok"
        )
    return [antivirus, flag("Tamper lock", defender.get("tamper_protected"), "On", "Off"),
            fresh, walls]  # fmt: skip


def flag(label: str, value: object, yes: str, no: str, wrong: str = "warn") -> Line:
    if isinstance(value, bool):
        return Line(label, yes if value else no, "ok" if value else wrong)
    return Line(label, "Not checked")


def moment(at: datetime) -> str:
    """In the time zone of the computer that writes the report, which is the owner's."""
    return at.astimezone().strftime("%d %b %Y, %H:%M")


def plural(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


# --- The picture: every part of the period is an island ------------------------------------


def _edges(start: datetime, end: datetime) -> tuple[list[datetime], str]:
    """Where one island ends and the next begins, and what an island stands for."""
    span = end - start
    if span <= timedelta(days=1, hours=1):
        return [start + span * n / 8 for n in range(9)], "3 hours"
    first = start.astimezone().replace(hour=0, minute=0, second=0, microsecond=0, tzinfo=None)
    last = end.astimezone().replace(tzinfo=None)
    step = 1 if span <= timedelta(days=32) else 7
    out = [first]
    while out[-1] < last:
        out.append(out[-1] + timedelta(days=step))
    # Without a zone while counting, so that a day with a clock change stays one day.
    return [d.astimezone() for d in out], "a day" if step == 1 else "a week"


def _picture(r: Report) -> str:
    edges, unit = _edges(r.start, r.end)
    count = len(edges) - 1
    width, sea = 1000 / count, 250
    parts = [list[Entry]() for _ in range(count)]
    for e in r.entries:
        n = next((n for n in range(count) if edges[n] <= e.at < edges[n + 1]), None)
        if n is not None:
            parts[n].append(e)
    built = [sum(e.kind in (EntryKind.CHANGED, EntryKind.DECIDED) for e in p) for p in parts]
    floor = min(11.0, 120 / max(1, *built))
    names = {s.device for s in r.silences}
    foggy = False
    art = []
    for n, entries in enumerate(parts):
        x, a, b = (n + 0.5) * width, edges[n], edges[n + 1]
        half = min(46.0, width * 0.42)
        quiet = bool(names) and len(names) == len(r.nodes) and all(
            any(s.device == d and s.start <= max(a, r.start) and s.end >= min(b, r.end)
                for s in r.silences)
            for d in names
        )  # fmt: skip
        dim = ' opacity=".45"' if quiet else ""
        levels = [e.level for e in entries if e.kind == EntryKind.FOUND]
        for k, level in enumerate(levels[:5]):
            tone = "beam2" if level == ThreatLevel.UNUSUAL else "beam"
            at = x + (k - (min(len(levels), 5) - 1) / 2) * min(9, half / 3)
            art.append(
                f'<path d="M{at - 1.5:.1f} {sea}L{at - 4.5:.1f} 34h9L{at + 1.5:.1f} {sea}z" '
                f'fill="url(#{tone})"/>'
            )
        art.append(
            f'<g{dim}><path d="M{x - half:.1f} {sea}q{half * 0.3:.1f} -13 {half * 0.7:.1f} -14'
            f'h{half * 0.6:.1f}q{half * 0.4:.1f} 1 {half * 0.7:.1f} 14z" fill="#b8654d"/>'
            f'<path d="M{x - half * 0.72:.1f} {sea - 10}'
            f'q{half * 0.72:.1f} -12 {half * 1.44:.1f} 0z" fill="#f5c08d"/></g>'
        )
        w = max(5.0, min(24.0, half * 0.6))
        if built[n]:
            high = built[n] * floor
            top = sea - 13 - high
            art.append(
                f'<rect x="{x - w / 2:.1f}" y="{top:.1f}" width="{w:.1f}" height="{high:.1f}" '
                f'fill="#ffe6c7"/><path d="M{x - w * 0.68:.1f} {top:.1f}'
                f'L{x:.1f} {top - w * 0.6:.1f}L{x + w * 0.68:.1f} {top:.1f}z" fill="#c4513f"/>'
            )
            if floor >= 5:
                art += [
                    f'<rect x="{x - w * 0.16:.1f}" y="{top + (k + 0.3) * floor:.1f}" '
                    f'width="{w * 0.32:.1f}" height="{floor * 0.42:.1f}" fill="#d98236"/>'
                    for k in range(built[n])
                ]
        if quiet:
            foggy = True
            art.append(
                f'<ellipse cx="{x:.1f}" cy="{sea - 12}" rx="{half * 1.15:.1f}" ry="17" '
                f'fill="#dfe9e6" opacity=".6"/>'
            )
        local = a.astimezone()
        name = local.strftime("%H:%M") if unit == "3 hours" else local.strftime("%d %b").lstrip("0")
        if unit == "a day" and count <= 8:
            name = local.strftime("%a ") + str(local.day)
        if count <= 16 or n % 5 == 0:
            # A long word at the edge would be cut off.
            side = min(max(x, 32.0), 968.0)
            art.append(f'<text x="{side:.1f}" y="{sea + 34}">{name}</text>')
        if levels or built[n]:
            told = [plural(len(levels), "light")] if levels else []
            told += [plural(built[n], "floor")] if built[n] else []
            said = str(len(levels) + built[n]) if count > 8 else ", ".join(told)
            art.append(f'<text class="n" x="{x:.1f}" y="{sea + 54}">{said}</text>')
    total = Counter(e.kind for e in r.entries)
    label = (
        f"Islands from {moment(r.start)} to {moment(r.end)}: {total[EntryKind.FOUND]} found, "
        f"{total[EntryKind.CHANGED]} changed, {total[EntryKind.DECIDED]} decided"
    )
    what = (
        f"Each island is {unit}. A floor of its tower is one change or decision, a light above it"
    )
    fog = " Fog means that no device reported." if foggy else ""
    return f"""<figure><div class="sea"><svg viewBox="0 0 1000 322" role="img" aria-label="{label}">
<defs><linearGradient id="sky" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1b4a63"/>
<stop offset=".45" stop-color="#d9604f"/><stop offset=".78" stop-color="#ffa468"/></linearGradient>
<linearGradient id="water" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#c98a63"/>
<stop offset=".25" stop-color="#1d6672"/><stop offset="1" stop-color="#062f3c"/></linearGradient>
<linearGradient id="beam" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ff3d2e"
 stop-opacity="0"/><stop offset="1" stop-color="#ff3d2e"/></linearGradient>
<linearGradient id="beam2" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffe08a"
 stop-opacity="0"/><stop offset="1" stop-color="#ffe08a"/></linearGradient></defs>
<rect width="1000" height="250" fill="url(#sky)"/><circle cx="815" cy="212" r="46" fill="#ffe9b8"/>
<rect y="246" width="1000" height="76" fill="url(#water)"/>{"".join(art)}</svg></div>
<figcaption>{what} one finding.{fog}</figcaption></figure>"""


# --- The words ------------------------------------------------------------------------------


def headline(r: Report) -> tuple[str, str]:
    if not r.checked and not r.waiting:
        return "Nothing was checked yet", "So this report cannot say how safe your devices are."
    serious = [w for w in r.waiting if w.level != ThreatLevel.UNUSUAL]
    if serious:
        n = len(serious)
        rest = len(r.waiting) - n
        also = f" {plural(rest, 'unusual thing waits', 'unusual things wait')} too." if rest else ""
        return (
            "One serious thing needs you" if n == 1 else f"{n} serious things need you",
            f"They come first below, each with the reason and what to do.{also}"
            if n > 1 else f"It comes first below, with the reason and what to do.{also}",
        )  # fmt: skip
    if r.waiting:
        n = len(r.waiting)
        return (
            "One unusual thing to look at" if n == 1 else f"{n} unusual things to look at",
            "Unusual is not dangerous by itself. Only you know whether it was meant to be so.",
        )
    return (
        "Nothing waits for you",
        "This covers only what was checked. It does not prove that a device is clean.",
    )


def _waiting(r: Report) -> str:
    order = list(ThreatLevel)
    out = []
    for w in sorted(
        r.waiting, key=lambda w: (order.index(ThreatLevel(w.level)), -w.last_at.timestamp())
    ):
        facts = "".join(f"<dt>{_e(a)}</dt><dd>{_e(b)}</dd>" for a, b in w.facts)
        tone = "warn" if w.level == ThreatLevel.UNUSUAL else "bad"
        out.append(
            f'<li class="{tone}"><p class="tag">{LEVEL[ThreatLevel(w.level)]}</p>'
            f'<h3>{_e(w.title)}</h3><p class="small">On {_e(w.device)}. '
            f"{SOURCE[EvidenceClass(w.evidence)]}. First seen {moment(w.first_at)}, last seen "
            f"{moment(w.last_at)}.</p><p>{_e(w.reason)}</p>"
            f"<p><b>What to do:</b> {_e(w.action)}</p>{f'<dl>{facts}</dl>' if facts else ''}</li>"
        )
    if not out:
        return ""
    return f'<section><h2>Needs you</h2><ul class="needs">{"".join(out)}</ul></section>'


def _log(r: Report) -> str:
    days: dict[str, list[Entry]] = {}
    for e in sorted(r.entries, key=lambda e: e.at, reverse=True):
        days.setdefault(e.at.astimezone().strftime("%A, %d %B %Y"), []).append(e)
    out = []
    for day, entries in days.items():
        # On a full day the findings and decisions stay, and changes give way.
        rank = {EntryKind.FOUND: 0, EntryKind.DECIDED: 1, EntryKind.CHANGED: 2, EntryKind.SYSTEM: 3}
        kept = {id(e) for e in sorted(entries, key=lambda e: rank[e.kind])[:MAX_PER_DAY]}
        rows = []
        for e in (e for e in entries if id(e) in kept):
            tone = e.kind.value
            if e.kind == EntryKind.FOUND:
                tone += " warn" if e.level == ThreatLevel.UNUSUAL else " bad"
            time = e.at.astimezone().strftime("%H:%M")
            where = f" On {_e(e.device)}." if e.device else ""
            source = f" {SOURCE[EvidenceClass(e.evidence)]}." if e.evidence else ""
            detail = f"{_e(e.detail)}" if e.detail else ""
            if e.since:
                detail += f" Happened after {moment(e.since)}, noticed at {time}."
            small = f"{detail}{where}{source}".strip()
            rows.append(
                f'<li class="{tone}"><time>{time}</time><div><b class="k">{_KIND[e.kind]}</b> '
                f"{_e(e.title)}{f'<p class=small>{small}</p>' if small else ''}</div></li>"
            )
        if len(entries) > len(kept):
            rest = Counter(_KIND[e.kind].lower() for e in entries if id(e) not in kept)
            said = ", ".join(f"{n} {k}" for k, n in rest.items())
            rows.append(
                f'<li class="more"><time></time><div>And {said}, not listed here.</div></li>'
            )
        out.append(f"<h3>{day}</h3><ol>{''.join(rows)}</ol>")
    body = "".join(out) or "<p>Nothing was recorded in this period.</p>"
    return f'<section class="log"><h2>What happened</h2>{body}</section>'


_STATE = {"ok": "✓", "warn": "!", "bad": "✕", "unknown": "?"}


def _nodes(r: Report) -> str:
    out = []
    for n in r.nodes:
        rows = "".join(
            f'<li class="{line.state}"><i aria-hidden="true">{_STATE[line.state]}</i>'
            f"<span>{_e(line.label)}</span><span>{_e(line.value)}</span></li>"
            for line in n.lines
        )
        out.append(
            f'<div><h3>{_e(n.name)}</h3><p class="small">{_e(n.about)}</p><ul>{rows}</ul></div>'
        )
    body = "".join(out) or "<p>No device is enrolled.</p>"
    return (
        '<section class="nodes"><h2>Your devices when this was written</h2>'
        f'<div class="pair">{body}</div></section>'
    )


def _uses(r: Report) -> str:
    if not r.uses:
        return ""
    rows = "".join(
        f"<li><time>{moment(at)}</time><div><b>{_e(name)}</b> {_e(what)}</div></li>"
        for what, name, at in sorted(r.uses, key=lambda u: u[2], reverse=True)[:30]
    )
    return (
        '<section class="log wide"><h2>Camera, microphone and location</h2><p class="small">'
        f"Windows keeps only the latest use of each program.</p><ol>{rows}</ol></section>"
    )


def _unknown(r: Report) -> str:
    rows = [f"<li>{_e(g)}</li>" for g in r.gaps]
    longest = sorted(r.silences, key=lambda s: s.start - s.end)[:12]
    rows += [
        f"<li>{_e(s.device)} did not report from {moment(s.start)} to {moment(s.end)}.</li>"
        for s in sorted(longest, key=lambda s: s.start)
    ]
    if len(r.silences) > len(longest):
        rows.append(f"<li>And {len(r.silences) - len(longest)} shorter times without reports.</li>")
    if r.silences_from and r.silences_from > r.start:
        rows.append(
            f"<li>Whether a device was silent before {moment(r.silences_from)} is not kept.</li>"
        )
    rows += [f"<li>{_e(x)}</li>" for x in r.limits]
    if not rows:
        return ""
    return (
        '<section class="unknown"><h2>What this cannot tell you</h2>'
        f"<ul>{''.join(rows)}</ul></section>"
    )


@cache
def _style() -> str:
    out = []
    for family, name, weight in (
        ("Outfit", "outfit-latin-400-normal", 400), ("Outfit", "outfit-latin-600-normal", 600),
        ("Unbounded", "unbounded-latin-600-normal", 600),
    ):  # fmt: skip
        raw = files("sentinel_core").joinpath("fonts", f"{name}.woff2").read_bytes()
        out.append(
            f"@font-face{{font-family:{family};font-weight:{weight};"
            f"src:url(data:font/woff2;base64,{base64.b64encode(raw).decode()})}}"
        )
    style = files("sentinel_core").joinpath("report.css").read_text("utf-8")
    return "".join(out) + style


# Whatever a name contains, a browser may load and run nothing.
_POLICY = "default-src 'none'; style-src 'unsafe-inline'; font-src data:"
Cited = tuple[str, Sequence[str]]


def letter(
    *, title: str, asked_at: datetime, by: str, summary: Cited | None, statements: Sequence[Cited],
    steps: Sequence[Cited], unknown: Sequence[str], records: Sequence[tuple[str, str, str | None]],
    dropped: int, left_out: int,
) -> str:  # fmt: skip
    """What an AI wrote, with every record it was given, so that a reader can check it."""

    def cited(c: Cited) -> str:
        marks = " ".join(f'<a href="#{_e(i)}">{_e(i)}</a>' for i in c[1])
        return f'{_e(c[0])} <span class="small">{marks}</span>'

    def part(name: str, items: Sequence[str], kind: str = "") -> str:
        rows = "".join(f"<li>{i}</li>" for i in items)
        return f'<section class="{kind}"><h2>{name}</h2><ul>{rows}</ul></section>' if rows else ""

    given = [
        f'<span id="{_e(i)}"><b>{_e(i)}</b> {_e(text)}</span><p class="small">'
        f"{SOURCE[EvidenceClass(source)] if source else 'Written by the owner'}.</p>"
        for i, text, source in records
    ]
    notes = [_e(u) for u in unknown]
    if dropped:
        were = "was" if dropped == 1 else "were"
        notes.append(
            f"{plural(dropped, 'statement')} of the AI had no support in the records "
            f"and {were} left out."
        )
    if left_out:
        notes.append(f"{plural(left_out, 'more record')} did not fit and was not given to the AI.")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="Content-Security-Policy" content="{_POLICY}">
<title>{_e(title)}</title><style>{_style()}</style></head><body>
<header><p class="brand"><span>SENTINEL X, written by an AI</span>
<span>{moment(asked_at)}</span></p><h1>{_e(title)}</h1>
{f'<p class="lead">{cited(summary)}</p>' if summary else ""}</header>
{part("In detail", [cited(s) for s in statements])}
{part("What you can do", [cited(s) for s in steps])}
{part("Not known", notes, "unknown")}{part("The records behind it", given)}
<footer><p>Written by {_e(by)}. An AI can be wrong. The numbers after a sentence lead to the records
it rests on. Levels were set by fixed rules, not by the AI.</p>
<p>This file holds private details, such as names of devices, programs and accounts.
Share it only with someone you trust.</p></footer>
</body></html>
"""


def render(r: Report) -> str:
    title, lead = headline(r)
    total = Counter(e.kind for e in r.entries)
    told = [
        f"{total[k]} {word}"
        for k, word in (
            (EntryKind.FOUND, "found"), (EntryKind.CHANGED, "changed"),
            (EntryKind.DECIDED, "decided"),
        )
    ]  # fmt: skip
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="Content-Security-Policy" content="{_POLICY}">
<title>SENTINEL X report, {moment(r.end)}</title><style>{_style()}</style></head><body>
<header><p class="brand"><span>SENTINEL X security report</span>
<span>{moment(r.start)} to {moment(r.end)}</span></p>
<h1>{title}</h1><p class="lead">{lead}</p>
<p class="lead">In this period: {", ".join(told)}.</p></header>
{_picture(r)}
{_waiting(r)}{_nodes(r)}{_log(r)}{_uses(r)}{_unknown(r)}
<footer><p>Written by {_e(r.made_by)} on {moment(r.end)}, from its own records.
No AI and no score.</p>
<p>This file holds private details, such as names of devices, programs and accounts.
Share it only with someone you trust.</p></footer>
</body></html>
"""
