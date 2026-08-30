"""Safety checks for Hermes-owned browser-harness daemon cleanup."""

from pathlib import Path

import psutil

from tools import browser_tool


class FakeProcess:
    def __init__(self, *, pid=321, name="task-1", home="/opt/data/profiles/content"):
        self.pid = pid
        self._name = name
        self._home = home
        self.wait_calls = []
        self.terminated = False
        self.killed = False

    def cmdline(self):
        return ["python", "-m", "browser_harness.daemon"]

    def environ(self):
        return {
            "BU_NAME": self._name,
            "HERMES_HOME": self._home,
            "HOME": self._home,
            "BH_RUNTIME_DIR": "/tmp/browser-harness",
            "BH_RUNTIME_DIR_SHARED": "1",
        }

    def create_time(self):
        return 123.5

    def wait(self, timeout):
        self.wait_calls.append(timeout)

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True


def test_process_record_accepts_only_the_profile_owned_exact_daemon():
    valid = FakeProcess()
    assert browser_tool._browser_harness_process_record(valid, {"task-1"}) == {
        "pid": 321,
        "create_time": 123.5,
        "name": "task-1",
    }

    assert browser_tool._browser_harness_process_record(
        FakeProcess(home="/tmp/untrusted"), {"task-1"}
    ) is None
    assert browser_tool._browser_harness_process_record(valid, {"another-task"}) is None


def test_shutdown_verifies_pid_identity_and_ipc_before_stopping(monkeypatch):
    proc = FakeProcess()
    monkeypatch.setattr(psutil, "Process", lambda pid: proc)
    requests = []

    def fake_ipc(socket_path: Path, request: dict):
        requests.append((socket_path, request))
        if request == {"meta": "ping"}:
            return {"pong": True, "pid": proc.pid}
        return {"ok": True}

    monkeypatch.setattr(browser_tool, "_browser_harness_ipc", fake_ipc)
    session = {
        browser_tool._BROWSER_HARNESS_RECORDS_KEY: [
            {"pid": proc.pid, "create_time": proc.create_time(), "name": "task-1"}
        ]
    }

    assert browser_tool._shutdown_tracked_browser_harness_daemons(session) == 1
    assert [request for _, request in requests] == [{"meta": "ping"}, {"meta": "shutdown"}]
    assert requests[0][0] == Path("/tmp/browser-harness/bu-task-1.sock")
    assert proc.wait_calls == [4]
    assert proc.terminated is False
    assert proc.killed is False
    assert session[browser_tool._BROWSER_HARNESS_RECORDS_KEY] == []
