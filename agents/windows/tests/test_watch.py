"""Watching files: made-up files are scrambled in a temporary folder. No malware is used."""

import json
import os
import random
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sentinel_agent import cli, files, runner, watch
from sentinel_agent.files import Tree, like_a_ransom_note, looks_scrambled, opened
from sentinel_agent.guard import Guard
from sentinel_agent.history import History
from sentinel_agent.watch import Choice, Watch, Watcher

WINDOWS = sys.platform == "win32"
NOW = datetime(2026, 12, 23, 12, tzinfo=UTC)
START = {
    "docx": b"PK\x03\x04", "pdf": b"%PDF-1.7", "jpg": b"\xff\xd8\xff\xe0", "png": b"\x89PNG\r\n",
    "mp4": b"\0\0\0\x20ftypisom", "xls": b"\xd0\xcf\x11\xe0",
}  # fmt: skip


def noise(size):
    """Pure chance gives one file in 5,000 the first bytes of a picture or a packed file."""
    return b"\x07\x07" + os.urandom(size - 2)


def content(kind, size=6000):
    """What a real file of this kind looks like: a start that says what it is, then noise."""
    if kind in START:
        return START[kind] + os.urandom(size)
    return b"".join(b"line %d, some words\n" % random.randrange(10**6) for _ in range(size // 25))


def fill(folder, count=40, kinds=("docx", "jpg", "pdf", "txt", "csv")):
    folder.mkdir(parents=True, exist_ok=True)
    out = []
    for n in range(count):
        kind = kinds[n % len(kinds)]
        out.append(folder / f"Secret name {n}.{kind}")
        out[-1].write_bytes(content(kind))
    return out


@pytest.fixture
def docs(tmp_path):
    fill(tmp_path / "docs")
    fill(tmp_path / "docs" / "deep" / "er", 10)
    return tmp_path / "docs"


@pytest.fixture
def tree(docs):
    t = Tree(str(docs))
    assert t.scan(0).files == 50
    return t


# --- What ransomware does -----------------------------------------------------------------


def in_place(f, n):
    f.write_bytes(noise(6000))


def new_ending(f, n):
    f.write_bytes(noise(6000))
    f.rename(f.with_name(f.name + ".lock3d"))


def copy_then_delete(f, n):
    f.with_name(f"{n:08x}.enc").write_bytes(noise(6000))
    f.unlink()


def only_the_start(f, n):
    f.write_bytes(noise(4096) + f.read_bytes()[4096:])


def keeps_the_time(f, n):
    before = f.stat()
    f.write_bytes(noise(before.st_size + 256))
    os.utime(f, ns=(before.st_atime_ns, before.st_mtime_ns))


@pytest.mark.parametrize(
    "way", [in_place, new_ending, copy_then_delete, only_the_start, keeps_the_time]
)
def test_files_made_unreadable_are_noticed(docs, tree, way):
    victims = sorted(docs.glob("*.*"))[:12]
    for n, f in enumerate(victims):
        way(f, n)
    # A virus scanner can hold a new file for a moment. The next look then tries it again.
    found = tree.scan(1).scrambled
    found += tree.scan(2).scrambled
    assert len(found) == len(set(found)) == 12, "each file counts once"
    assert tree.scan(3).scrambled == []


def test_a_slow_one_that_works_between_looks_is_noticed(docs, tree):
    """New files in one look, the old ones deleted in the next."""
    victims = sorted(docs.glob("*.*"))[:12]
    for n in range(12):
        (docs / f"{n}.enc").write_bytes(noise(6000))
    assert tree.scan(1).scrambled == []
    for f in victims:
        f.unlink()
    assert len(tree.scan(600).scrambled) == 12
    # Scrambled first and renamed later is still one file.
    more = sorted(docs.glob("*.*"))[-1]
    more.write_bytes(noise(6000))
    assert len(tree.scan(601).scrambled) == 1
    more.rename(more.with_name(more.name + ".x"))
    tree.scan(602)
    assert len(tree.damaged) == 13


def test_what_is_older_than_an_hour_no_longer_counts(docs, tree):
    for f in sorted(docs.glob("*.*"))[:5]:
        f.write_bytes(noise(6000))
    tree.scan(1)
    assert len(tree.damaged) == 5
    tree.scan(4000)
    assert not tree.damaged


# --- What ordinary work does --------------------------------------------------------------


def git(folder, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=folder, check=True, capture_output=True,
    )  # fmt: skip


def unzipping(docs):
    pack = docs / "pack.zip"
    with zipfile.ZipFile(pack, "w", zipfile.ZIP_DEFLATED) as z:
        for n in range(300):
            z.writestr(f"dir{n % 7}/file {n}.bin", noise(5000))
            z.writestr(f"dir{n % 7}/file {n}.docx", content("docx"))
    yield
    with zipfile.ZipFile(pack) as z:
        z.extractall(docs)
    yield
    # Unpacked again over the same files, and the package thrown away.
    with zipfile.ZipFile(pack) as z:
        z.extractall(docs)
    pack.unlink()


def packing_and_deleting_the_originals(docs):
    for f in sorted(docs.glob("*.*"))[:30]:
        with zipfile.ZipFile(f.with_suffix(".zip"), "w", zipfile.ZIP_DEFLATED) as z:
            z.write(f)
        f.unlink()
    yield


def switching_git_branches(docs):
    git(docs, "init", "-q", "-b", "one")
    git(docs, "add", ".")
    git(docs, "commit", "-qm", "1")
    yield
    git(docs, "checkout", "-qb", "two")
    fill(docs, 40)
    shutil.rmtree(docs / "deep")
    git(docs, "add", "-A")
    git(docs, "commit", "-qm", "2")
    yield
    git(docs, "checkout", "-q", "one")
    yield
    git(docs, "gc", "-q", "--prune=now")
    git(docs, "checkout", "-q", "two")


def installing_packages(docs):
    """The files npm and pip leave behind, next to the owner's own."""
    for where in ("node_modules", "vendor"):
        for n in range(400):
            f = docs / where / f"p{n % 40}" / f"{n}.js"
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(content("js", 600))
            f.with_suffix(".bin").write_bytes(noise(3000))
    yield
    shutil.rmtree(docs / "vendor")
    (docs / "package.json").write_bytes(content("json"))
    yield


def copying_photos(docs):
    fill(docs / "camera", 200, ("jpg", "mp4"))
    fill(docs, 200, ("jpg",))
    yield
    for f in sorted(docs.glob("*.jpg"))[:100]:
        f.rename(f.with_name(f"Trip {f.name}"))
    yield
    for f in docs.glob("Trip*"):
        f.write_bytes(content("jpg"))  # Edited all at once.
    yield
    shutil.move(docs / "camera", docs / "deep" / "camera")


def saving_by_replacing(docs):
    """Office writes a new file, deletes the old one and gives the new one its name."""
    for round_ in range(2):
        for f in sorted(docs.glob("*.*")):
            new = f.with_name(f"~{round_}{f.stem}.tmp")
            new.write_bytes(content(f.suffix[1:]))
            f.unlink()
            if f.suffix == ".pdf":
                yield
            new.rename(f)
        yield


def deleting(docs):
    for f in docs.glob("*.*"):
        f.unlink()
    yield


@pytest.mark.parametrize(
    "work",
    [
        unzipping, packing_and_deleting_the_originals, switching_git_branches, installing_packages,
        copying_photos, saving_by_replacing, deleting,
    ],
)  # fmt: skip
def test_ordinary_work_sets_nothing_off(docs, tree, work):
    clock = 0
    for clock, _ in enumerate(work(docs), 1):
        assert tree.scan(clock).scrambled == []
    for later in range(5):
        tree.scan(clock + 1 + later)
    assert not tree.damaged and not tree.notes


def test_noise_is_told_from_files():
    assert looks_scrambled(noise(4096)) and looks_scrambled(noise(300))
    for kind in [*START, "txt"]:
        assert not looks_scrambled(content(kind)[:4096]), kind
    assert not looks_scrambled(b"") and not looks_scrambled(noise(100))
    assert not looks_scrambled("تجربة اردو ".encode() * 300)
    assert not looks_scrambled(Path(sys.executable).read_bytes()[:4096])


def test_names_of_ransom_notes():
    for name in ("HOW_TO_DECRYPT.txt", "restore-my-files.html", "Your files are encrypted.txt"):
        assert like_a_ransom_note(name), name
    for name in ("README.md", "readme.txt", "notes.txt", "decrypt.py", "Recovery plan.txt"):
        assert not like_a_ransom_note(name), name


def test_files_only_in_the_cloud_are_never_opened(docs, monkeypatch):
    monkeypatch.setattr(files, "in_cloud", lambda info: True)
    monkeypatch.setattr(files, "opened", lambda path: pytest.fail("this would download the file"))
    t = Tree(str(docs))
    t.scan(0)
    for n, f in enumerate(sorted(docs.glob("*.*"))[:12]):
        copy_then_delete(f, n)
    in_place(sorted(docs.glob("*.*"))[-1], 0)
    assert t.scan(1).scrambled == []


def test_too_many_files_are_said_and_the_rest_is_not_taken_for_deleted(docs):
    t = Tree(str(docs), max_files=45)
    first = t.scan(0)
    assert first.files == 40 and not first.complete
    assert t.scan(1).scrambled == [] and not t._places


@pytest.mark.skipif(not WINDOWS, reason="Windows only")
def test_windows_paths_links_and_sharing(tmp_path, docs):
    deep = docs
    for _ in range(8):
        deep = deep / ("long name " * 4).strip()
    os.makedirs(files.long_path(str(deep)))
    far = Path(files.long_path(str(deep))) / "a.docx"
    far.write_bytes(content("docx"))
    subprocess.run(["cmd", "/c", "mklink", "/J", str(docs / "loop"), str(docs)], check=True)
    t = Tree(str(docs))
    assert t.scan(0).files == 51, "the junction must not be followed"
    far.write_bytes(noise(6000))
    assert len(t.scan(1).scrambled) == 1
    # Others can rename and delete a file while it is being read.
    f = next(docs.glob("*.docx"))
    fd = opened(str(f))
    try:
        f.rename(f.with_name("other.docx"))
        (docs / "other.docx").unlink()
    finally:
        os.close(fd)


# --- The agent ----------------------------------------------------------------------------


@pytest.fixture
def agent(tmp_path, docs, monkeypatch):
    """The real watcher and history, one look at a time. There is no backend."""
    monkeypatch.setattr(watch, "usual_folders", lambda: {"Documents": docs})
    monkeypatch.setattr(watch, "system_files", dict)

    class Agent:
        dir = tmp_path / "agent"
        alerts: list = []

    a = Agent()
    a.alerts, a.choice = [], Choice(a.dir)
    a.history = History(a.dir / "history.db")
    a.guard = Guard(a.history, lambda *text: a.alerts.append(text))
    a.watch = a.guard.files = Watch(a.dir)
    a.watcher = Watcher(a.watch, a.guard, lambda: History(a.dir / "history.db"))
    a.look = lambda: a.watcher.once(a.history)
    yield a
    a.history.close()


def scramble(docs, start, end):
    for n, f in enumerate(sorted(docs.glob("*.*"))[start:end]):
        in_place(f, n)


def test_a_warning_without_any_backend_and_without_names(agent, docs):
    agent.choice.add(docs)
    assert agent.look() >= watch.SHORTEST
    scramble(docs, 0, 9)
    assert agent.look() == watch.ALARMED
    assert not agent.alerts, "nine files are not enough"
    scramble(docs, 9, 12)
    agent.look()
    [(title, body)] = agent.alerts
    assert title == "SENTINEL X: act now" and "Documents" in body and "Wi-Fi off" in body
    [event] = agent.history.events()
    assert (event.rule, event.level, event.evidence) == (
        "files.scrambled",
        "suspicious",
        "INFERRED",
    )
    assert ["Files made unreadable in the last hour", "12"] in event.facts
    sent = json.dumps([event.report(), agent.watch.status().data, agent.watch.status().detail])
    for private in ("Secret", str(docs), docs.parent.name, ".docx"):
        assert private not in sent
    assert len(agent.watch.names()) == 12 and "Secret name" in agent.watch.names()[0][3]


def test_more_files_do_not_alert_again_and_a_verdict_holds(agent, docs):
    agent.choice.add(docs)
    agent.look()
    scramble(docs, 0, 12)
    agent.look()
    scramble(docs, 12, 20)
    agent.look()
    [event] = agent.history.events()
    assert (
        len(agent.alerts) == 1 and ["Files made unreadable in the last hour", "20"] in event.facts
    )
    now = datetime.now(UTC)
    agent.history.confirmed([event])
    agent.history.judged(now, {event.fingerprint: ("resolved", now)})
    agent.look()
    assert not agent.history.events(), "nothing new happened, so it stays closed"
    scramble(docs, 20, 22)
    agent.look()
    assert len(agent.history.events()) == 1 and len(agent.alerts) == 2


def test_a_ransom_note_needs_fewer_files_and_folders_count_together(agent, docs, tmp_path):
    other = tmp_path / "work"
    fill(other, 10)
    agent.choice.add(docs)
    assert agent.choice.add(other).label == "Folder 2"
    agent.look()
    for folder in (docs, other):
        (folder / "HOW TO DECRYPT.txt").write_text("made up")
    scramble(docs, 1, 3)  # The note itself comes first.
    agent.look()
    assert not agent.alerts
    scramble(other, 1, 2)
    agent.look()
    [event] = agent.history.events()
    assert event.title.endswith("Documents, Folder 2")
    assert ["Names like a ransom note", "2"] in event.facts


def test_an_alert_that_failed_before_does_not_hold_this_one_back(agent, docs):
    agent.guard._alert_again = time.monotonic() + 3600
    agent.choice.add(docs)
    agent.look()
    scramble(docs, 0, 12)
    agent.look()
    assert len(agent.alerts) == 1


def test_a_folder_that_is_missing_is_said_and_comes_back_quietly(agent, docs):
    agent.choice.add(docs)
    agent.look()
    before = agent.watch.revision
    docs.rename(docs.with_name("away"))
    agent.look()
    status = agent.watch.status()
    assert status.status == "LIMITED" and "Documents cannot be read" in status.detail
    assert agent.watch.revision == before + 1
    assert agent.history.checks()[0][1] == "LIMITED"
    docs.with_name("away").rename(docs)
    agent.look()
    assert agent.watch.status().status == "AVAILABLE" and not agent.alerts


def test_files_that_should_stay_the_same(agent, docs):
    f = docs / "Secret name 3.txt"
    agent.choice.add(f, unchanging=True)
    agent.choice.add(docs / "deep", unchanging=True)
    agent.look()
    f.write_bytes(b"x")
    (docs / "deep" / "Secret new.txt").write_bytes(b"x")
    next((docs / "deep" / "er").iterdir()).unlink()
    # The agent was off meanwhile, and starts again from what it saved.
    agent.watch = Watch(agent.dir)
    agent.watcher = Watcher(agent.watch, agent.guard, lambda: agent.history)
    agent.look()
    one, two = agent.history.events()
    assert one.title == "Item 1 that you keep unchanged was changed"
    assert two.title == "Item 2 that you keep unchanged is gone"
    assert two.facts == [["Missing files", "1"], ["New files", "1"]]
    assert "Secret" not in json.dumps([one.report(), two.report()])
    assert {n[1] for n in agent.watch.names()} == {"Changed", "Missing", "New"}
    agent.watch._kept_due = 0
    agent.look()
    assert len(agent.history.waiting()) == 2 and len(agent.watch.names()) == 3


def test_a_change_with_a_forged_time_is_found_by_the_daily_reading(agent, docs):
    f = docs / "Secret name 3.txt"
    agent.choice.add(f, unchanging=True)
    agent.look()
    before = f.stat()
    f.write_bytes(b"y" * before.st_size)
    os.utime(f, ns=(before.st_atime_ns, before.st_mtime_ns))
    agent.watch._kept_due = 0
    agent.look()
    assert not agent.history.events()
    agent.watch._kept_due = agent.watch._reread_due = 0
    agent.look()
    assert len(agent.history.events()) == 1


def test_a_changed_system_file_is_only_unusual(agent, tmp_path, monkeypatch):
    hosts = tmp_path / "hosts"
    monkeypatch.setattr(watch, "system_files", lambda: {"Windows hosts file": (hosts, "Because.")})
    agent.look()
    hosts.write_text("1.2.3.4 bank.example")
    agent.watch._kept_due = 0
    agent.look()
    [event] = agent.history.events()
    assert (event.level, event.title) == ("unusual", "Windows hosts file was created")
    assert "bank" not in json.dumps(event.report()) and not agent.alerts


@pytest.mark.skipif(not WINDOWS, reason="Windows only")
def test_the_real_places_on_windows(tmp_path):
    found = watch.usual_folders()
    assert found and all(p.is_absolute() for p in found.values())
    w = Watch(tmp_path)
    w.look(NOW, 0)
    kept = json.loads((tmp_path / watch.KEPT).read_text())
    assert set(kept) == set(watch.system_files()) and len(kept["Windows hosts file"]) == 1


def test_names_are_forgotten_after_90_days(agent):
    agent.watch._remember(NOW - timedelta(days=91), "Changed", [("Folder 1", "old")])
    agent.watch._remember(NOW, "Changed", [("Folder 1", "new")])
    assert [n[3] for n in agent.watch.names()] == ["new"]


def test_choosing(agent, docs, tmp_path):
    first = agent.choice.add(docs)
    assert first.label == "Documents"
    with pytest.raises(ValueError, match="Already watched"):
        agent.choice.add(docs / "deep")
    with pytest.raises(ValueError, match="inside it"):
        agent.choice.add(tmp_path)
    with pytest.raises(ValueError, match="no such folder"):
        agent.choice.add(docs / "Secret name 3.txt")
    with pytest.raises(ValueError, match="Not watched"):
        agent.choice.remove("9")
    agent.choice.remove(str(docs))
    # A number is never used twice, so an old event cannot seem to be about a new folder.
    assert agent.choice.add(docs / "deep").label == "Folder 2"


def test_it_does_not_wait_for_the_other_checks(agent, docs, monkeypatch):
    """The other checks hang here, as PowerShell can for most of a minute."""
    monkeypatch.setattr(watch, "SHORTEST", 0.1)
    agent.choice.add(docs)
    stop, hang = threading.Event(), threading.Event()
    monkeypatch.setattr(agent.guard, "check", lambda *_: hang.wait(20))
    loop = threading.Thread(target=runner.run, args=(None, 30, stop), kwargs={"guard": agent.guard})
    loop.start()
    agent.watcher.start()
    try:
        end = time.monotonic() + 10
        while not agent.watch.status().data["looked_at"] and time.monotonic() < end:
            time.sleep(0.05)
        scramble(docs, 0, 15)
        while not agent.alerts and time.monotonic() < end:
            time.sleep(0.05)
        assert len(agent.alerts) == 1
    finally:
        stop.set()
        hang.set()
        agent.watcher.finish()
        loop.join()
    assert not agent.watcher.is_alive()


def test_commands(tmp_path, docs, monkeypatch, capsys):
    monkeypatch.setenv("SENTINEL_AGENT_DIR", str(tmp_path / "agent"))
    monkeypatch.setattr(watch, "usual_folders", lambda: {"Documents": docs})
    shown = []
    monkeypatch.setattr(cli.alerts, "show", lambda *a: shown.append(a))

    def run(*args):
        monkeypatch.setattr(sys, "argv", ["sentinel-agent", "watch", *args])
        code = cli.main()
        out = capsys.readouterr()
        return code, out.out + out.err

    assert "Off." in run()[1]
    code, out = run("on")
    assert code == 0 and "1. Documents" in out and "not running" in out
    assert run("on")[1].count("Documents") == out.count("Documents"), "twice changes nothing"
    code, out = run("add", str(docs / "deep"), "--unchanging")
    assert code == 0 and "every change is reported" in out
    assert run("add")[0] == 1 and run("remove", "7")[0] == 1
    assert "No watched file" in run("report")[1]
    Watch(tmp_path / "agent")._remember(NOW, "Changed", [("Folder 1", "a\x1b[2Jb")])
    assert "a?[2Jb" in run("report")[1]
    assert "Off." in run("off")[1]
    left = set(Path(watch.tempfile.gettempdir()).glob("sentinel-x-test-*"))
    code, out = run("test")
    assert code == 0 and "Noticed 20 of 20" in out
    assert set(Path(watch.tempfile.gettempdir()).glob("sentinel-x-test-*")) == left
    assert len(shown) == WINDOWS
    assert not (tmp_path / "agent" / "history.db").exists(), "a drill is not an event"
