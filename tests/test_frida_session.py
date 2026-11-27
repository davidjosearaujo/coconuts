"""run_frida_race's session lifetime, against a fake device whose app the test drives.

What is under test is when the session ends: at the key deadline plus --live-seconds normally,
and only when the app exits once there is nothing to decrypt offline (open_ended). The clock is
faked so every deadline has already passed the moment it is set, and the app only exits after the
loop has demonstrably kept polling past them; so nothing depends on how fast the machine is.
"""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from coconuts import frida_dump
from coconuts.frida_dump import FileWriter, run_frida_race

WAIT = 10  # a bound on a wait that should return at once; only a hung test ever reaches it


class CountingEvent(threading.Event):
    """An Event that counts how often it is checked: the live loop checks open_ended once a tick."""

    def __init__(self) -> None:
        super().__init__()
        self.checks = 0

    def is_set(self) -> bool:
        self.checks += 1
        return super().is_set()


class FakeScript:
    def __init__(self) -> None:
        self.on_message = None

    def on(self, _signal, callback) -> None:
        self.on_message = callback

    def load(self) -> None:
        pass


class FakeSession:
    def __init__(self) -> None:
        self.script = FakeScript()
        self.on_detached = None
        self.detached = False

    def on(self, _signal, callback) -> None:
        self.on_detached = callback

    def create_script(self, _src: str) -> FakeScript:
        return self.script

    def detach(self) -> None:
        self.detached = True


class FakeDevice:
    """The game: resumed by run_frida_race, then whatever the test's `app` does."""

    name = "fake"

    def __init__(self) -> None:
        self.session = FakeSession()
        self.resumed = threading.Event()
        self.killed = False

    def spawn(self, _argv) -> int:
        return 4242

    def attach(self, _pid: int) -> FakeSession:
        return self.session

    def resume(self, _pid: int) -> None:
        self.resumed.set()

    def kill(self, _pid: int) -> None:
        self.killed = True

    # -- what the app does --------------------------------------------------------------------
    def load_script(self, path: str, body: bytes) -> None:
        self.session.script.on_message({"type": "send", "payload": {"type": "file", "path": path}}, body)

    def send_key(self, key: bytes) -> None:
        self.session.script.on_message({"type": "send", "payload": {"type": "key", "key": key.hex()}}, None)

    def exit(self) -> None:
        self.session.on_detached("process-terminated", None)


@pytest.fixture(autouse=True)
def fast_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every deadline is over as soon as it is set: each reading is a day after the last."""
    now = [0.0]

    def monotonic() -> float:
        now[0] += 86400
        return now[0]

    monkeypatch.setattr(frida_dump.time, "monotonic", monotonic)
    monkeypatch.setattr(frida_dump, "LIVE_TICK", 0.001)


def run(tmp_path: Path, device: FakeDevice, app, open_ended: threading.Event | None,
        timeout: float = 10, live_seconds: float = 5) -> tuple[bytes | None, FileWriter]:
    writer = FileWriter(str(tmp_path / "out"))
    t = threading.Thread(target=app, daemon=True)
    t.start()
    try:
        key = run_frida_race(device, "com.example.game", "// agent", writer, timeout, live_seconds,
                             threading.Event(), open_ended=open_ended)
    finally:
        writer.close()
    t.join(WAIT)
    return key, writer


def keeps_polling(event: CountingEvent, ticks: int = 50) -> None:
    """Returns once the live loop has checked `event` `ticks` more times: long past any deadline."""
    start = event.checks
    for _ in range(WAIT * 1000):
        if event.checks - start >= ticks:
            return
        threading.Event().wait(0.001)
    raise AssertionError("the live loop stopped polling")


class TestOpenEnded:
    def test_the_session_outlives_every_deadline_until_the_app_exits(self, tmp_path: Path) -> None:
        device, open_ended = FakeDevice(), CountingEvent()
        open_ended.set()

        def app() -> None:
            device.resumed.wait(WAIT)
            keeps_polling(open_ended)
            device.load_script("assets/main/index.js", b"late script")
            keeps_polling(open_ended)
            device.exit()

        key, writer = run(tmp_path, device, app, open_ended)
        assert key is None
        assert writer.saved == 1
        assert (tmp_path / "out/assets/main/index.js").read_bytes() == b"late script"
        assert not device.killed, "the game is left running, as after any live capture"

    def test_a_captured_key_does_not_end_it(self, tmp_path: Path) -> None:
        """--dynamic-only still reports a key the hook sees, but the dumps are what it's for."""
        device, open_ended = FakeDevice(), CountingEvent()
        open_ended.set()

        def app() -> None:
            device.resumed.wait(WAIT)
            device.send_key(b"thekey")
            keeps_polling(open_ended)
            device.load_script("main.js", b"after the key")
            device.exit()

        key, writer = run(tmp_path, device, app, open_ended)
        assert key is not None and key.rstrip(b"\0") == b"thekey"
        assert writer.saved == 1

    def test_set_part_way_by_the_static_track(self, tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
        """The static track learns there is nothing to decrypt only once it has read the APK,
        while Frida is already waiting for a key. A frozen clock keeps that wait from ever
        timing out, so the switch is the only way out of it."""
        monkeypatch.setattr(frida_dump.time, "monotonic", lambda: 0.0)
        device, open_ended = FakeDevice(), CountingEvent()

        def app() -> None:
            device.resumed.wait(WAIT)
            open_ended.set()
            keeps_polling(open_ended)
            device.load_script("main.js", b"dumped after the switch")
            device.exit()

        _key, writer = run(tmp_path, device, app, open_ended)
        assert writer.saved == 1


class TestTimed:
    def test_without_it_the_session_ends_at_the_deadline(self, tmp_path: Path) -> None:
        """The usual race: no key in --timeout, --live-seconds more, then the offline pass."""
        device = FakeDevice()

        def app() -> None:
            device.resumed.wait(WAIT)   # and then never exits on its own

        key, writer = run(tmp_path, device, app, None)
        assert key is None
        assert writer.saved == 0
        assert device.session.detached
