"""New programs that start with Windows: which ones deserve a warning, and which do not."""

import os
import shutil
import subprocess
import sys
import warnings
from pathlib import Path

import pytest
from sentinel_core.events import gather
from sentinel_core.rules import Lists

from sentinel_agent import guard, inventory, newcomers
from sentinel_agent.capabilities import ProbeError
from sentinel_agent.guard import Guard
from sentinel_agent.history import History
from sentinel_agent.inventory import Collector, Listing

LOCAL = r"C:\Users\sam\AppData\Local"
TOOL = rf'"{LOCAL}\Tool\tool.exe" --quiet'
only_windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")


def entry(command, name="Tool", source="run", enabled=None):
    return {
        "key": f"{source}|{name}".lower(), "name": name, "source": source, "location": "HKCU",
        "command": command, "user": "sam", "enabled": enabled,
    }  # fmt: skip


@pytest.fixture
def computer(monkeypatch):
    """A computer on which `items` starts with Windows and `files` says what each file is."""

    class Computer:
        items, scope = [entry(rf"{LOCAL}\Old\old.exe", "Old")], "user"
        files, asked, alerts = {}, [], []

        def check(self):
            self.guard._check_one("startup")
            self.guard.raise_alerts(self.history)
            return [(e.rule, e.level) for e in self.history._all()]

    c = Computer()
    c.files, c.asked, c.alerts = {}, [], []

    def signatures(paths):
        c.asked += paths
        if c.files is None:
            raise ProbeError("TimeoutExpired")
        return [c.files.get(p, "unsigned") for p in paths]

    monkeypatch.setattr(newcomers, "signatures", signatures)
    collectors = {"startup": Collector(lambda: Listing(c.items, "ok", scope=c.scope), 900)}
    monkeypatch.setattr(guard, "COLLECTORS", collectors)
    monkeypatch.setattr(inventory, "COLLECTORS", collectors)
    c.history = History()
    c.guard = Guard(c.history, lambda *a: c.alerts.append(a))
    return c


def test_only_what_is_new_causes_a_warning_and_only_once(computer):
    assert computer.check() == [] and computer.asked == [], "the starting point"
    computer.items = [*computer.items, entry(TOOL)]
    assert computer.check() == [("autostart.new", "suspicious")]
    assert len(computer.alerts) == 1
    assert computer.check() and len(computer.alerts) == 1 and len(computer.asked) == 1
    # The backend refuses fields it does not know.
    assert not {"new", "new_file"} & set(computer.guard.outbox["startup"]["items"][-1])


def test_a_restart_of_the_agent_forgets_nothing(tmp_path):
    items = [entry(TOOL)]
    history = History(tmp_path / "history.db")
    newcomers.learn(history, items, "user")
    history.close()
    history = History(tmp_path / "history.db")
    assert newcomers.mark(history, items, "user") == items
    history.close()


def test_signed_programs_and_updates_are_ordinary(computer):
    discord = LOCAL + r"\Discord\app-{}\Discord.exe"
    computer.items = [entry(discord.format("1.0.9"), "Discord")]
    computer.check()
    computer.items = [
        entry(discord.format("1.0.10"), "Discord"),
        entry(rf'"{LOCAL}\Microsoft\OneDrive\OneDrive.exe" /background', "OneDrive"),
        entry(r'"C:\Program Files\App\app.exe" --log D:\logs\app.log', "App"),
        entry(r"%windir%\system32\rundll32.exe sysmain.dll,Start", "Main", "task", True),
        entry("COM handler {0000}", "Handler", "task", True), entry(None, "Nothing"),
    ]  # fmt: skip
    computer.files = {rf"{LOCAL}\Microsoft\OneDrive\OneDrive.exe": "valid"}
    assert computer.check() == [] and len(computer.asked) == 1


def test_an_administrator_sees_more_tasks_which_are_not_new(computer):
    computer.check()
    computer.scope = "admin"
    computer.items = [*computer.items, entry(rf"{LOCAL}\B\b.exe", "Hidden", "task", True)]
    assert computer.check() == []
    computer.items = [*computer.items, entry(rf"{LOCAL}\C\c.exe", "Late", "task", True)]
    assert computer.check() == [("autostart.new", "suspicious")]


def test_an_entry_switched_on_later_is_news(computer):
    computer.check()
    computer.items = [entry(TOOL, source="task", enabled=False)]
    assert computer.check() == []
    computer.items = [entry(TOOL, source="task", enabled=True)]
    assert computer.check() == [("autostart.new", "suspicious")]


def test_no_answer_about_a_signature_is_asked_again(computer):
    computer.check()
    computer.items, computer.files = [entry(TOOL)], None
    assert computer.check() == [("autostart.new", "unusual")] and computer.alerts == []
    computer.files = {}
    assert computer.check() == [("autostart.new", "suspicious")] and len(computer.alerts) == 1


@pytest.mark.parametrize(
    "command,why",
    [
        (rf"rundll32.exe {LOCAL}\Tool\x.dll,Start", "unsigned"),
        (rf"powershell -w hidden -File {LOCAL}\a.ps1", "unsigned"),
        (r"C:\Windows\..\Users\sam\x.exe", "unsigned"),
        (r"C:\ProgramData\Tool\gone.exe", "missing"),
        (rf"{LOCAL}\Tool\what.lnk", "unknown"),
        (r"\\server\share\x.exe", "network"),
        (rf'{LOCAL}\Python\python.exe -c "print()"', "interpreter"),
    ],
)
def test_why(computer, command, why):
    computer.files = {
        r"C:\ProgramData\Tool\gone.exe": "missing", rf"{LOCAL}\Python\python.exe": "valid",
    }  # fmt: skip
    assert newcomers.standing(command)[0] == why
    found = gather("startup", Lists([{**entry(command), "new": why, "new_file": "x"}], []))
    assert "autostart.new" in [f.rule for f in found.values()]
    assert not [a for a in computer.asked if a.startswith("\\\\")], "never ask another computer"


def test_one_warning_is_enough(computer):
    computer.check()
    computer.items = [entry(rf"{LOCAL}\Temp\x.exe")]
    assert computer.check() == [("autostart.drop_folder", "suspicious")]


def test_its_own_entries_only(monkeypatch):
    monkeypatch.setattr(newcomers.sys, "prefix", r"C:\Users\sam\SENTINEL-X\.venv")
    own = (
        r'"C:\Users\sam\SENTINEL-X\.venv\Scripts\pythonw.exe" -P -m sentinel_backend.desktop start'
    )
    assert newcomers.ours(own)
    assert not newcomers.ours(own.replace("SENTINEL-X", "Other"))
    assert not newcomers.ours(own.replace("-P -m sentinel_backend.desktop", "evil.py"))


@only_windows
def test_windows_tells_signed_from_unsigned_and_missing(tmp_path):
    signed = shutil.copy(Path(os.environ["SystemRoot"], "System32", "where.exe"), tmp_path)
    changed = tmp_path / "changed.exe"
    changed.write_bytes(Path(signed).read_bytes() + b"x")
    script = tmp_path / "it's [a] script.ps1"
    script.write_text("exit")
    unsigned = Path(sys.executable).with_name("sentinel-agent.exe")
    paths = [signed, changed, script, unsigned, tmp_path / "none.exe"]
    assert newcomers.signatures([str(p) for p in paths]) == [
        "valid", "unsigned", "unsigned", "unsigned", "missing",
    ]  # fmt: skip


@only_windows
def test_everything_that_starts_with_this_windows_as_if_it_were_new():
    """A real list of ordinary entries, to see how many false alarms it would cause."""
    items = inventory.report("startup")["items"]
    looked = [(i, newcomers.standing(i["command"])) for i in items if i["command"]]
    told = [f"{why}: {i['name']}: {i['command']}" for i, why in looked if why]
    outside = sum(bool(newcomers.files(i["command"])) for i, _ in looked)
    warnings.warn(f"{len(items)} entries, {outside} outside, flagged: {told}", stacklevel=1)
    assert len(items) > 50
    assert not [t for t in told if "\\Microsoft\\" in t]


@only_windows
@pytest.mark.skipif(not os.environ.get("CI"), reason="writes to the Startup folder")
def test_a_shortcut_in_the_startup_folder_is_followed(tmp_path):
    target = tmp_path / "Tool one.exe"
    target.touch()
    folder = Path(os.environ["APPDATA"], r"Microsoft\Windows\Start Menu\Programs\Startup")
    folder.mkdir(parents=True, exist_ok=True)
    link = folder / "sentinel-test.lnk"
    script = (
        "$l = (New-Object -ComObject WScript.Shell).CreateShortcut($env:LINK);"
        "$l.TargetPath = $env:TARGET; $l.Arguments = '--quiet'; $l.Save()"
    )
    env = {**os.environ, "LINK": str(link), "TARGET": str(target)}
    try:
        subprocess.run(["powershell", "-NoProfile", "-Command", script], env=env, check=True)
        items = inventory.report("startup")["items"]
    finally:
        link.unlink(missing_ok=True)
    [command] = [i["command"] for i in items if i["name"] == "sentinel-test"]
    assert command.lower().endswith('tool one.exe" --quiet') and command[1:3] == str(target)[:2]
