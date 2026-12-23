"""Notices when files in a folder turn into noise, which is what ransomware does to them.

It compares names, sizes and times. The first few kilobytes are read only of files that changed, or
that took the place of one that vanished. Nothing is ever written, moved or deleted here, and no
content leaves this module: the only answer is whether a file still looks like a file.
"""

import math
import os
import re
import stat
import sys
import threading
from collections import Counter, deque
from collections.abc import Iterator
from dataclasses import dataclass, field

MAX_FILES = 100_000
SAMPLE = 4096
# A minute of heavy work, such as switching a large git branch, is spread over several looks.
READS_PER_SCAN = 400
WINDOW_SECONDS = 3600
MAX_FRESH = 2000

# Large, often rebuilt, and nothing in them is the owner's own work.
SKIPPED = {
    "node_modules", ".git", ".venv", "venv", "__pycache__", "$recycle.bin",
    "system volume information", ".gradle", ".next",
}  # fmt: skip

# Files that say at the start what they are, or that are text. Losing that is what counts.
TYPED = frozenset(
    """doc docx docm dot dotx xls xlsx xlsm xlsb ppt pptx pptm pps ppsx odt ods odp rtf pdf epub
    txt csv md html htm xml json tex ini log sql svg css js py java c cpp h cs php sh ipynb
    jpg jpeg png gif bmp tif tiff heic webp psd ai cr2 nef arw dng dwg
    mp3 wav flac m4a ogg mp4 mov avi mkv wmv zip rar 7z gz one pst mdb accdb sqlite kdbx""".split()
)

_STARTS = (
    b"PK\x03\x04", b"PK\x05\x06", b"\xd0\xcf\x11\xe0", b"%PDF", b"%!PS", b"{\\rtf", b"\xff\xd8\xff",
    b"\x89PNG", b"GIF8", b"BM", b"II*\0", b"MM\0*", b"II+\0", b"MM\0+", b"IIRO", b"IIRS", b"IIU\0",
    b"FUJIFILM", b"8BPS", b"RIFF", b"RF64", b"FORM", b"ID3", b"\xff\xfb", b"\xff\xfa", b"\xff\xf3",
    b"\xff\xf2", b"\xff\xf1", b"\xff\xf9", b"OggS", b"fLaC", b"\x1aE\xdf\xa3", b"0&\xb2u", b".RMF",
    b"\0\0\x01\xba", b"\0\0\x01\xb3", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"\x1f\x8b", b"BZh",
    b"\xfd7zXZ\0", b"(\xb5/\xfd", b"\x04\"M\x18", b"x\x01", b"x\x5e", b"x\x9c", b"x\xda", b"MSCF",
    b"MZ", b"\x7fELF", b"SQLite format 3", b"!BDN", b"wOFF", b"wOF2", b"OTTO", b"ttcf",
    b"\0\x01\0\0", b"PACK", b"DIRC", b"AC10", b"\x03\xd9\xa2\x9a", b"\xe4\x52\x5c\x7b", b"AT&T",
    b"age-encryption.org",
)  # fmt: skip
_BOXES = (b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip")

_NOTE = re.compile(
    r"decrypt|ransom|(?:restore|recover|unlock|get[\W_]*back)[\W_]*(?:my|your|all|the)?[\W_]*"
    r"(?:files?|data)|(?:files?|data)[\W_]*(?:are[\W_]*)?(?:encrypted|recovery|locked)",
    re.I,
)
_NOTE_TYPES = {"txt", "html", "htm", "hta", "rtf", "url"}

# Windows marks files whose content is only in the cloud. Reading one would download it.
_IN_CLOUD = 0x1000 | 0x40000 | 0x400000
_JUNCTION = 0xA0000003

Mark = tuple[int, int]


def extension(name: str) -> str:
    return name.rpartition(".")[2].lower() if "." in name else ""


def like_a_ransom_note(name: str) -> bool:
    return extension(name) in _NOTE_TYPES and bool(_NOTE.search(name))


def looks_scrambled(start: bytes) -> bool:
    """Whether this is noise without any sign of what it is. Compressed files carry such a sign."""
    if len(start) < 256 or start.startswith(_STARTS) or start[4:8] in _BOXES:
        return False
    if start[257:262] == b"ustar":
        return False
    size = len(start)
    entropy = -sum(n / size * math.log2(n / size) for n in Counter(start).values())
    # A short sample of noise cannot hold every byte equally often, so it reaches less.
    return entropy > (7.5 if size >= 2048 else 6.8)


def long_path(path: str) -> str:
    """Windows otherwise stops at 260 characters."""
    if sys.platform != "win32" or path.startswith("\\\\"):
        return path
    return "\\\\?\\" + path


def opened(path: str) -> int:
    """A file descriptor for reading that never stands in the way of another program.

    Python's own open() keeps others from renaming or deleting the file meanwhile, which would make
    git and similar tools fail now and then.
    """
    if sys.platform != "win32":
        return os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    import ctypes
    import msvcrt

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel32.CreateFileW
    create.restype = ctypes.c_void_p
    create.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
        ctypes.c_uint32, ctypes.c_void_p,
    ]  # fmt: skip
    read, share_all, existing, no_recall = 0x80000000, 7, 3, 0x00100000
    handle = create(path, read, share_all, None, existing, no_recall, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)


def in_cloud(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & _IN_CLOUD)


def entries(folder: str) -> Iterator[tuple[os.DirEntry[str], os.stat_result]]:
    """What is directly in a folder. Links are left out, so nothing is seen twice or outside."""
    with os.scandir(folder) as found:
        for entry in found:
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == _JUNCTION:
                continue
            yield entry, info


@dataclass
class _Place:
    """What recently happened in one folder. Times are in seconds."""

    gone: dict[str, float] = field(default_factory=dict)
    # New files, and whether they are noise. None means not looked at yet.
    fresh: dict[str, tuple[float, bool | None]] = field(default_factory=dict)


@dataclass(frozen=True)
class Scan:
    files: int
    # False when the folder holds more than is watched, or a part of it could not be read.
    complete: bool
    # Files found to be unreadable in this look.
    scrambled: list[str]


class Tree:
    """One watched folder. The first look only sets the starting point."""

    def __init__(self, root: str, max_files: int = MAX_FILES) -> None:
        self.root, self._max = root, max_files
        self._known: dict[str, dict[str, Mark]] | None = None
        self._places: dict[str, _Place] = {}
        self._changed: dict[str, float] = {}
        # Files made unreadable, and ransom notes, with the time they were noticed.
        self.damaged: dict[str, float] = {}
        self.notes: dict[str, float] = {}

    def scan(self, now: float, stop: threading.Event | None = None) -> Scan:
        """Raises OSError when the folder itself cannot be read."""
        first = self._known is None
        old, seen = self._known or {}, {}
        count, complete = 0, True
        waiting = deque([long_path(self.root)])
        while waiting:
            if stop and stop.is_set():
                return Scan(count, False, [])
            folder = waiting.popleft()
            here: dict[str, Mark] = {}
            try:
                for entry, info in entries(folder):
                    if stat.S_ISDIR(info.st_mode):
                        if entry.name.lower() not in SKIPPED:
                            waiting.append(entry.path)
                    elif stat.S_ISREG(info.st_mode):
                        # A file that is only in the cloud cannot be judged here. Zero marks it.
                        here[entry.name] = (0 if in_cloud(info) else info.st_mtime_ns, info.st_size)
            except FileNotFoundError:
                if folder == long_path(self.root):
                    raise
                continue
            except OSError:
                if folder == long_path(self.root):
                    raise
                complete = False
                if folder in old:  # Not readable now, which does not mean that its files are gone.
                    seen[folder] = old[folder]
                continue
            count += len(here)
            if count > self._max:
                complete = False
                count -= len(here)
                break
            seen[folder] = here
            if not first and here != (before := old.get(folder, {})):
                self._compare(folder, before, here, now)
        else:
            old = {}
        # After stopping early, the rest keeps its last state instead of looking deleted.
        self._known = {**old, **seen}
        self._forget(now)
        return Scan(count, complete, self._inspect(now))

    def _compare(
        self, folder: str, before: dict[str, Mark], here: dict[str, Mark], now: float
    ) -> None:
        place = self._places.get(folder) or _Place()
        had_files = any(extension(n) in TYPED for n in before)
        for name, mark in here.items():
            if name in before:
                if before[name] != mark and mark[0] and extension(name) in TYPED:
                    self._changed[os.path.join(folder, name)] = now
            elif place.gone.pop(name, None) is not None:
                # Many programs save by deleting the file and writing it again.
                self._changed[os.path.join(folder, name)] = now
            else:
                if like_a_ransom_note(name):
                    self.notes[os.path.join(folder, name)] = now
                # In a folder without earlier files a new one cannot have replaced anything.
                if had_files and mark[0] and len(place.fresh) < MAX_FRESH:
                    place.fresh[name] = (now, None)
        for name in before.keys() - here.keys():
            place.fresh.pop(name, None)
            self._changed.pop(os.path.join(folder, name), None)
            if extension(name) in TYPED:
                place.gone[name] = now
        if place.gone or place.fresh:
            self._places[folder] = place

    def _forget(self, now: float) -> None:
        end = now - WINDOW_SECONDS
        for times in (self.damaged, self.notes, self._changed):
            for path in [p for p, at in times.items() if at < end]:
                del times[path]
        for folder, place in list(self._places.items()):
            place.gone = {n: at for n, at in place.gone.items() if at >= end}
            place.fresh = {n: v for n, v in place.fresh.items() if v[0] >= end}
            if not (place.gone or place.fresh) or folder not in (self._known or {}):
                del self._places[folder]

    @staticmethod
    def _noise(path: str) -> bool | None:
        """None when it cannot be read right now, so that the next look tries again."""
        try:
            with os.fdopen(opened(path), "rb", buffering=0) as f:
                return looks_scrambled(f.read(SAMPLE))
        except FileNotFoundError:
            return False
        except OSError:
            return None

    def _inspect(self, now: float) -> list[str]:
        out, reads = [], 0
        for path in list(self._changed):
            if reads >= READS_PER_SCAN:
                return out
            reads += 1
            noise = self._noise(path)
            if noise is None:
                continue
            del self._changed[path]
            if noise and path not in self.damaged:
                self.damaged[path] = now
                out.append(path)
        for folder, place in self._places.items():
            if not place.gone:
                continue
            for name, (at, noise) in list(place.fresh.items()):
                if noise is None:
                    if reads >= READS_PER_SCAN:
                        return out
                    reads += 1
                    noise = self._noise(os.path.join(folder, name))
                    if noise is None:
                        continue
                    if not noise:
                        del place.fresh[name]
                        continue
                    place.fresh[name] = (at, True)
                if not place.gone:
                    break
                # One file vanished and noise took its place. Which one is a guess, except when
                # the new name begins with the old one.
                was = next((g for g in place.gone if name.startswith(g)), next(iter(place.gone)))
                del place.gone[was], place.fresh[name]
                path, before = os.path.join(folder, name), os.path.join(folder, was)
                if self.damaged.pop(before, None) is None:
                    out.append(path)
                self.damaged[path] = now
        return out
