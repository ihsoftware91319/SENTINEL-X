"""Asks threat databases about internet addresses, for the services the owner turned on.

Apart from the online AI (`online`), this is the only code in the backend that connects to the
internet. Without a saved key nothing is sent. With one, only the address itself is sent: never
which computer, program or account it is about. Private addresses are never sent.
"""

import ipaddress
import json
import logging
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

import httpx
from sentinel_core.rules import public_address
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from ..errors import ApiError
from ..models import EvidenceClass, IntelAnswer, IntelService, InventoryKind, Verdict
from ..schemas import IntelAnswerOut
from ..security import utcnow

if TYPE_CHECKING:
    from ..state import AppState

log = logging.getLogger("sentinel.intel")

FRESH = timedelta(hours=24)
MAX_WAITING = 1000
MAX_ANSWER_BYTES = 5_000_000
# Kept back from automatic lookups, so the owner can always check an address by hand.
RESERVE = 100
# Asked about when a key is saved. It is Google's public DNS server, so it reveals nothing.
PROBE = "8.8.8.8"

Read = Callable[[dict[str, Any]], tuple[Verdict, str]]


class BadAnswer(Exception):
    """The service answered something this code does not understand."""


def _count(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


def read_abuseipdb(body: dict[str, Any]) -> tuple[Verdict, str]:
    data = body["data"]
    score, reports = int(data["abuseConfidenceScore"]), int(data["totalReports"])
    text = f"Abuse confidence {score}%, {_count(reports, 'report', 'reports')} in 90 days."
    if data.get("isWhitelisted"):
        return Verdict.NOT_LISTED, f"{text} On the service's list of trusted addresses."
    # 75 is where the service itself starts to recommend blocking.
    if score >= 75:
        return Verdict.LISTED, text
    return (Verdict.MENTIONED if reports else Verdict.NOT_LISTED), text


def read_urlhaus(body: dict[str, Any]) -> tuple[Verdict, str]:
    status = body["query_status"]
    if status == "no_results":
        return Verdict.NOT_LISTED, "Not known for spreading malware."
    if status != "ok":
        raise BadAnswer(str(status)[:60])
    urls = body.get("urls") or []
    online = sum(u.get("url_status") == "online" for u in urls)
    if online:
        return Verdict.LISTED, f"Spreads malware now: {_count(online, 'link', 'links')} online."
    known = int(body.get("url_count") or len(urls))
    return (
        Verdict.MENTIONED,
        f"Spread malware before: {_count(known, 'link', 'links')}, none online.",
    )


def read_otx(body: dict[str, Any]) -> tuple[Verdict, str]:
    # Anyone can publish a report there, and well-known harmless addresses appear in many.
    # So a mention is context, never a reason to call an address malicious.
    count = int(body["pulse_info"]["count"])
    if body.get("validation"):
        return Verdict.NOT_LISTED, "Marked by the service as a known harmless address."
    if not count:
        return Verdict.NOT_LISTED, "Not mentioned in any community report."
    text = f"Mentioned in {_count(count, 'community report', 'community reports')}."
    return Verdict.MENTIONED, f"{text} Anyone can write these, so this alone proves nothing."


@dataclass(frozen=True)
class Service:
    id: str
    name: str
    about: str
    key_url: str
    key_header: str
    request: Callable[[str], dict[str, Any]]
    read: Read
    # Lookups a day. AbuseIPDB's free plan allows 1,000. The others name no number for this, so
    # the same limit keeps the use modest.
    daily: int = 1000
    ipv6: bool = True


def _otx_url(address: str) -> str:
    version = ipaddress.ip_address(address).version
    return f"https://otx.alienvault.com/api/v1/indicators/IPv{version}/{address}/general"


SERVICES = {
    s.id: s
    for s in (
        Service(
            "abuseipdb", "AbuseIPDB",
            "Reports of attacks and spam from an address, by server owners worldwide.",
            "https://www.abuseipdb.com/account/api", "Key",
            lambda a: {
                "method": "GET", "url": "https://api.abuseipdb.com/api/v2/check",
                "params": {"ipAddress": a, "maxAgeInDays": "90"},
            },
            read_abuseipdb,
        ),
        Service(
            "urlhaus", "URLhaus",
            "Addresses that spread malware, collected by abuse.ch. Older addresses (IPv4) only.",
            "https://auth.abuse.ch/", "Auth-Key",
            lambda a: {
                "method": "POST", "url": "https://urlhaus-api.abuse.ch/v1/host/",
                "data": {"host": a},
            },
            read_urlhaus, ipv6=False,
        ),
        Service(
            "otx", "AlienVault OTX",
            "Community reports that mention an address. Shown as context only.",
            "https://otx.alienvault.com/api", "X-OTX-API-KEY",
            lambda a: {"method": "GET", "url": _otx_url(a)}, read_otx,
        ),
    )
}  # fmt: skip


@dataclass
class _Waiting:
    # From a security event, so it goes to every service, not only those set to check everything.
    event: bool = False
    items: dict[tuple[str, str, str], dict[str, Any]] = field(default_factory=dict)


@dataclass
class Queue:
    """Addresses to look up. In memory only: whatever is lost arrives again with the next list."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    waiting: dict[str, _Waiting] = field(default_factory=dict)

    def add(
        self, address: str, event: bool, source: tuple[str, str], item: dict[str, Any] | None
    ) -> None:
        """Without an item the answer is only kept, and no rule runs on it."""
        with self.lock:
            if address not in self.waiting and len(self.waiting) >= MAX_WAITING:
                return
            entry = self.waiting.setdefault(address, _Waiting())
            entry.event |= event
            if item:
                entry.items[(*source, item["key"])] = item

    def take(self) -> tuple[str, _Waiting] | None:
        with self.lock:
            address = next((a for a, w in self.waiting.items() if w.event), None)
            if address is None:
                address = next(iter(self.waiting), None)
            return (address, self.waiting.pop(address)) if address else None


# --- What is known already -----------------------------------------------------------------


def answers(db: Session, addresses: Iterable[str]) -> dict[str, list[IntelAnswerOut]]:
    out: dict[str, list[IntelAnswerOut]] = {}
    wanted = select(IntelAnswer).where(IntelAnswer.address.in_(list(addresses)))
    for a in db.scalars(wanted.order_by(IntelAnswer.address, IntelAnswer.service)):
        out.setdefault(a.address, []).append(
            IntelAnswerOut(
                service=SERVICES[a.service].name, address=a.address, verdict=Verdict(a.verdict),
                evidence=EvidenceClass(a.evidence), summary=a.summary, checked_at=a.checked_at,
            )
        )  # fmt: skip
    return out


def _peer(item: dict[str, Any]) -> str | None:
    return public_address(item.get("remote_address") or item.get("source"))


def listed(
    db: Session, items: list[dict[str, Any]], now: datetime
) -> dict[str, list[tuple[str, str]]]:
    """Addresses in these items that a database lists, for the rules to judge."""
    addresses = {a for i in items if (a := _peer(i))}
    out: dict[str, list[tuple[str, str]]] = {}
    if not addresses:
        return out
    rows = db.scalars(
        select(IntelAnswer)
        .where(IntelAnswer.verdict == Verdict.LISTED, IntelAnswer.checked_at > now - FRESH)
        .order_by(IntelAnswer.service)
    )
    for a in rows:
        if a.address in addresses:
            out.setdefault(a.address, []).append((SERVICES[a.service].name, a.summary))
    return out


def _same_home(address: str, local: Any) -> bool:
    """With IPv6, other devices at home also have public addresses. They share the first half."""
    ip = ipaddress.ip_address(address)
    if ip.version != 6 or not local:
        return False
    try:
        return ipaddress.ip_address(str(local).split("%")[0]) in ipaddress.ip_network(
            f"{address}/64", strict=False
        )
    except ValueError:
        return False


def enqueue(
    state: "AppState", device_id: str, kind: str, items: list[dict[str, Any]], found: frozenset[str]
) -> None:
    """Note which addresses of a list to look up. Does nothing until a service is turned on."""
    if kind not in (InventoryKind.CONNECTIONS, InventoryKind.SECURITY_LOG):
        return
    with state.db.read() as db:
        enabled = db.scalars(select(IntelService)).all()
    if not enabled:
        return
    every = any(s.every_address for s in enabled)
    for item in items:
        address = _peer(item)
        if address is None or _same_home(address, item.get("local_address")):
            continue
        if address in found or every:
            state.intel.add(address, address in found, (device_id, kind), item)


def enqueue_found(state: "AppState", device_id: str, found: frozenset[str]) -> None:
    """The same for events a computer kept while it was offline. The connections are gone by now."""
    with state.db.read() as db:
        if not db.scalar(select(func.count()).select_from(IntelService)):
            return
    for address in found:
        # An IPv6 address may be a device at home, and nothing is left to tell by.
        if ipaddress.ip_address(address).version == 4:
            state.intel.add(address, True, (device_id, "events"), None)


# --- Asking --------------------------------------------------------------------------------


class Refused(Exception):
    """The lookup did not work. `pause` says how long to leave the service alone."""

    def __init__(self, message: str, pause: timedelta | None) -> None:
        super().__init__(message)
        self.message, self.pause = message, pause


def _fetch(state: "AppState", service: Service, key: str, address: str) -> tuple[Verdict, str]:
    # Redirects are not followed, because the key would travel along.
    with (
        httpx.Client(
            transport=state.intel_transport, timeout=15, follow_redirects=False,
            headers={"Accept": "application/json", "User-Agent": "sentinel-x"},
        ) as http,
        http.stream(**service.request(address), headers={service.key_header: key}) as response,
    ):  # fmt: skip
        if response.status_code in (401, 403):
            raise Refused(f"{service.name} did not accept the key.", timedelta(hours=24))
        if response.status_code == 429:
            wait = response.headers.get("Retry-After", "")
            seconds = min(int(wait), 86_400) if wait.isdecimal() else 3600
            raise Refused(f"The limit at {service.name} is used up.", timedelta(seconds=seconds))
        if response.status_code == 404 and service.id == "otx":
            return Verdict.NOT_LISTED, "Not known to the service."
        if response.status_code != 200:
            raise Refused(
                f"{service.name} answered with status {response.status_code}.",
                timedelta(minutes=15),
            )
        body = b""
        for part in response.iter_bytes():
            body += part
            if len(body) > MAX_ANSWER_BYTES:
                raise BadAnswer("too long")
        return service.read(json.loads(body))


def ask(state: "AppState", service: Service, key: str, address: str) -> tuple[Verdict, str]:
    try:
        verdict, summary = _fetch(state, service, key, address)
    except httpx.HTTPError as exc:
        log.warning("%s not reachable (%s)", service.id, type(exc).__name__)
        raise Refused(f"{service.name} could not be reached.", timedelta(minutes=5)) from exc
    except (BadAnswer, ValueError, KeyError, TypeError, AttributeError) as exc:
        # Never guess. An answer that is not understood is not "not listed".
        log.warning("%s gave an answer that was not understood (%r)", service.id, exc)
        message = f"{service.name} gave an answer that SENTINEL X does not understand."
        raise Refused(message, timedelta(minutes=15)) from exc
    return verdict, summary[:500]


def _today() -> str:
    return utcnow().date().isoformat()


def used_today(row: IntelService) -> int:
    return row.used if row.used_on == _today() else 0


def lookup(state: "AppState", service: Service, address: str, *, by_hand: bool) -> bool:
    """Get one answer into the cache. Returns whether a request was made. Raises Refused."""
    now = utcnow()
    if ipaddress.ip_address(address).version == 6 and not service.ipv6:
        return False
    with state.db.write() as db:
        row = db.get(IntelService, service.id)
        cached = db.get(IntelAnswer, (address, service.id))
        if row is None or (cached and cached.checked_at > now - FRESH):
            return False
        if row.paused_until and row.paused_until > now:
            if by_hand:
                raise Refused(row.problem or f"{service.name} is paused.", None)
            return False
        used = used_today(row)
        if used >= service.daily - (0 if by_hand else RESERVE):
            if by_hand:
                raise Refused(f"Today's limit for {service.name} is used up.", None)
            return False
        # Counted before asking, so a crash cannot lead to too many requests.
        row.used_on, row.used = _today(), used + 1
        sealed = row.sealed_key
    try:
        verdict, summary = ask(state, service, _unseal(state, service, sealed), address)
    except Refused as exc:
        # Only if the key is still the one that was refused.
        with state.db.write() as db:
            db.execute(
                update(IntelService)
                .where(IntelService.id == service.id, IntelService.sealed_key == sealed)
                .values(problem=exc.message, paused_until=now + exc.pause if exc.pause else None)
            )
        state.hub.publish("intel")
        raise
    with state.db.write() as db:
        row = db.get(IntelService, service.id)
        if row is None:
            return True  # Turned off meanwhile, so the answer is not kept.
        row.last_ok_at, row.problem, row.paused_until = utcnow(), None, None
        db.merge(
            IntelAnswer(
                address=address, service=service.id, verdict=verdict, summary=summary,
                evidence=EvidenceClass.EXTERNAL_INTEL, checked_at=utcnow(),
            )
        )  # fmt: skip
    return True


def _unseal(state: "AppState", service: Service, sealed: str) -> str:
    try:
        return state.key.unseal(f"intel:{service.id}", sealed)
    except ValueError as exc:
        message = f"The saved {service.name} key cannot be read. Enter it again."
        raise Refused(message, timedelta(hours=24)) from exc


def check(state: "AppState", address: str) -> tuple[list[IntelAnswerOut], list[str]]:
    """Look an address up now, because the owner asked. Returns answers and what went wrong."""
    with state.db.read() as db:
        enabled = db.scalars(select(IntelService.id).order_by(IntelService.id)).all()
    if not enabled:
        raise ApiError(409, "no_service", "Turn on a threat database first.")
    problems = []
    for name in enabled:
        try:
            lookup(state, SERVICES[name], address, by_hand=True)
        except Refused as exc:
            problems.append(exc.message)
    with state.db.read() as db:
        return answers(db, [address]).get(address, []), problems


def step(state: "AppState") -> bool:
    """Look up one waiting address. Returns whether there was one."""
    taken = state.intel.take()
    if taken is None:
        return False
    address, waiting = taken
    with state.db.read() as db:
        enabled = [
            s.id for s in db.scalars(select(IntelService)) if waiting.event or s.every_address
        ]
    asked = False
    for name in enabled:
        try:
            asked |= lookup(state, SERVICES[name], address, by_hand=False)
        except Refused as exc:
            log.info("lookup postponed: %s", exc)
    if asked:
        _judge(state, waiting)
        time.sleep(0.2)  # Be gentle: a first list can hold a hundred addresses.
    return True


def _judge(state: "AppState", waiting: _Waiting) -> None:
    """Run the rule again on the items that waited. The connection itself may be gone by now."""
    from ..models import Device
    from . import actions, detection

    lists: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for (device_id, kind, _), item in waiting.items.items():
        lists.setdefault((device_id, kind), []).append(item)
    suggested = False
    with state.db.write() as db:
        for (device_id, kind), items in lists.items():
            if db.get(Device, device_id):
                detection.run(db, device_id, kind, items, utcnow(), only="intel.listed")
                suggested |= actions.suggest(db, state, device_id, utcnow())
    if suggested:
        state.hub.publish("actions")
    # Even without a finding, an event may now show an answer.
    state.hub.publish("events")
    state.hub.publish("intel")
