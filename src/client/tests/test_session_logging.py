from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path


def environment(state: Path, value: str | None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() != "QOH99_LOG"}
    env["QOH99_NETPLAY_STATE_DIR"] = str(state)
    if value is not None:
        env["QOH99_LOG"] = value
    return env


def launch(caster: str, state: Path, value: str | None) -> list[Path]:
    subprocess.run([caster, "analyze-desync", str(state / "missing.jsonl")],
                   env=environment(state, value), cwd=state, timeout=20,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   creationflags=subprocess.CREATE_NO_WINDOW)
    return sorted((state / "logs").glob("session_*"))


def archived_log(archive: Path) -> str:
    with zipfile.ZipFile(archive) as z:
        name = next(n for n in z.namelist() if n.endswith("client.log"))
        return z.read(name).decode("utf-8", "replace")


def kill_running_caster(caster: str, state: Path) -> Path:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen([caster, "relay", "--bind", "127.0.0.1", "--port", str(port)],
                               env=environment(state, None), cwd=state,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            logs = list((state / "logs").glob("session_*/client.log"))
            if logs and "client log  built" in logs[0].read_text("utf-8", "replace"):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("a running caster wrote no client.log")
    finally:
        process.kill()
        process.wait(10)
    return logs[0]


def main() -> int:
    caster = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="qoh99-session-log-") as root:
        states = {}
        for name in ("default", "quiet", "killed"):
            states[name] = Path(root) / name
            states[name].mkdir()

        saved = launch(caster, states["default"], None)
        assert len(saved) == 1 and saved[0].suffix == ".zip", saved
        assert "client log  built" in archived_log(saved[0])

        assert launch(caster, states["quiet"], "0") == []

        killed = kill_running_caster(caster, states["killed"])
        assert "client log  built" in killed.read_text("utf-8", "replace")
        saved = launch(caster, states["killed"], "0")
        assert [p.suffix for p in saved] == [".zip"], saved
        assert "client log  built" in archived_log(saved[0])
    print("session logging: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
