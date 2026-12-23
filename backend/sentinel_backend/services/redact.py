"""Replaces what names the owner before records leave the computer, and puts it back afterwards.

The online AI needs to know that two events are about the same account, not whose account it is. So
each name becomes a fixed placeholder such as user-A. The list that says who user-A is never leaves
this computer.

Replaced are account names, device names, addresses of the home network, e-mail addresses, hardware
and account numbers, and passwords or tokens in commands. Program names, file names and public
internet addresses stay, because they are what the question is about. No list like this can be
complete, which is why the owner sees the exact text before it is sent.
"""

import ipaddress
import re
from dataclasses import dataclass, field, replace

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Device, DeviceInventory, InventoryKind, Platform, SecurityEvent, User
from .evidence import Evidence, clean

# Accounts and groups that every Windows computer has. They say nothing about the owner.
_COMMON = {
    "system", "local service", "network service", "localsystem", "localservice", "networkservice",
    "administrator", "administrators", "guest", "defaultaccount", "wdagutilityaccount", "public",
    "default", "default user", "all users", "nt authority", "nt service", "builtin", "workgroup",
    "window manager", "font driver host", "microsoftaccount", "azuread", "iis apppool",
    "autorite nt", "root", "nobody", "owner", "user", "admin",
}  # fmt: skip

_HOME = re.compile(
    # Up to the next separator, because the name can hold spaces. Else up to the next space.
    r"(?:(?<=[\\/]users[\\/])|(?<=\\documents and settings\\)|(?<=/home/))"
    r"(?:[^\\/:\"‹›¦]{1,64}(?=[\\/])|[^\\/\s\"',;:]+)",
    re.I,
)
_EMAIL = re.compile(r"(?<!://)(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_MAC = re.compile(r"(?<![\w:-])[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}(?![\w:-])", re.I)
_SID = re.compile(r"\bS-1-5-21(?:-\d+){2,}")
_ADDRESS = re.compile(
    r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\d)|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})", re.I
)
_SECRET = re.compile(
    r"(?:\b(?:pass(?:word|wd)?|pwd|[\w-]*token|[\w-]*secret|[\w-]*api[_-]?key|access[_-]?key|sig)"
    r"\s*[=:]\s*|(?<!\w)--?(?:pass(?:word|wd)?|pwd|[\w-]*token|[\w-]*secret|[\w-]*key)\s+"
    r"|\bbearer\s+)([^\s&;,\"']+)",
    re.I,
)
_URL_LOGIN = re.compile(r"(?<=://)[^/\s@]+(?=@)")
_PLACEHOLDER = re.compile(
    r"\b(?:user|computer|phone|local-address|email|hardware|account-number|secret)-[A-Z]{1,2}\b",
    re.I,
)

NOTE = """\


Words such as user-A, computer-A, phone-A and local-address-A stand for private names that were \
left out. Copy them exactly as they are, and do not guess what they stand for."""


def _letters(n: int) -> str:
    return chr(65 + n) if n < 26 else chr(64 + n // 26) + chr(65 + n % 26)


@dataclass
class Redactor:
    # What was found so far, in lower case, and its placeholder.
    given: dict[str, str] = field(default_factory=dict)
    # The way back, by placeholder in lower case.
    original: dict[str, str] = field(default_factory=dict)

    def _name(self, kind: str, value: str) -> str:
        if (key := value.lower()) not in self.given:
            count = sum(p.startswith(f"{kind}-") for p in self.given.values())
            self.given[key] = f"{kind}-{_letters(count)}"
            self.original[self.given[key].lower()] = value
        return self.given[key]

    def know(self, kind: str, value: str | None) -> None:
        """A name to replace wherever it appears."""
        value = clean(value or "").strip(" .,")
        if value and value.lower() not in _COMMON:
            self._name(kind, value)

    def account(self, value: str | None) -> None:
        """An account as Windows writes it: bob, PC\\bob, or an e-mail address."""
        domain, _, name = str(value or "").rpartition("\\")
        if domain.lower() in ("nt authority", "nt service", "window manager", "font driver host"):
            return
        self.know("computer", domain)
        if "@" not in name:
            self.know("user", name)

    def hide(self, text: str) -> str:
        def address(m: re.Match[str]) -> str:
            try:
                ip = ipaddress.ip_address(m.group())
            except ValueError:
                return m.group()
            if ip.is_global or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
                return m.group()
            return self._name("local-address", m.group())

        def secret(m: re.Match[str]) -> str:
            return m.group()[: m.start(1) - m.start()] + self._name("secret", m.group(1))

        def home(m: re.Match[str]) -> str:
            common = m.group().lower() in _COMMON
            return m.group() if common else self._name("user", m.group())

        text = _SECRET.sub(secret, text)
        text = _URL_LOGIN.sub(lambda m: self._name("secret", m.group()), text)
        text = _EMAIL.sub(lambda m: self._name("email", m.group()), text)
        text = _SID.sub(lambda m: self._name("account-number", m.group()), text)
        text = _MAC.sub(lambda m: self._name("hardware", m.group()), text)
        text = _HOME.sub(home, text)
        text = _ADDRESS.sub(address, text)
        # The longest first, so that "bob" does not break up "bob-laptop". One or two letters are
        # only replaced as part of a path, or half of every sentence would be gone.
        names = sorted((n for n in self.given if len(n) > 2), key=len, reverse=True)
        if not names:
            return text
        known = re.compile(rf"(?<!\w)(?:{'|'.join(map(re.escape, names))})(?!\w)", re.I)
        # Placeholders stay whole, also when somebody is called "user".
        parts = re.split(f"({_PLACEHOLDER.pattern})", text, flags=re.I)
        return "".join(
            p if i % 2 else known.sub(lambda m: self.given[m.group().lower()], p)
            for i, p in enumerate(parts)
        )

    def restore(self, text: str) -> str:
        return _PLACEHOLDER.sub(lambda m: self.original.get(m.group().lower(), m.group()), text)


def learn(db: Session) -> Redactor:
    """Every name the backend knows, not only those in the records at hand."""
    r = Redactor()
    for d in db.scalars(select(Device).order_by(Device.enrolled_at)):
        r.know("phone" if d.platform == Platform.ANDROID else "computer", d.name)
    for name in db.scalars(select(User.username)):
        r.know("user", name)
    kinds = {
        InventoryKind.PROCESSES: "user", InventoryKind.SERVICES: "account",
        InventoryKind.SECURITY_LOG: "account",
    }  # fmt: skip
    for row in db.scalars(select(DeviceInventory).where(DeviceInventory.kind.in_(kinds))):
        for value in sorted({str(i.get(kinds[InventoryKind(row.kind)]) or "") for i in row.items}):
            r.account(value)
    # Sign-ins leave the list after a while, but the events about them stay.
    for facts in db.scalars(select(SecurityEvent.facts)):
        for f in facts:
            if "account" in f["label"].lower():
                for value in f["value"].split(", "):
                    r.account(value)
    return r


def hide_all(r: Redactor, ev: Evidence, question: str | None) -> tuple[Evidence, str | None]:
    """A copy of the records for sending. Twice, so a name found late also goes from the start."""
    for text in [*(x.text for x in ev.records), *ev.gaps, question or ""]:
        r.hide(text)
    records = [x.model_copy(update={"text": r.hide(x.text)}) for x in ev.records]
    sent = replace(ev, title="", records=records, gaps=[r.hide(g) for g in ev.gaps])
    return sent, r.hide(clean(question, 500)) if question else None
