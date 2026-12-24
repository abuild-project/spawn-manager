#!/usr/bin/env python3
#
# Copyright (C) 2026 secunet Security Networks AG
#
# This program is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation; either version 2 of the License, or (at your option)
# any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
# more details.

"""Require the actual manager to reap its group before catchable shutdown."""

from contextlib import chdir, contextmanager
import ctypes
import errno
import json
import os
from pathlib import Path
import shlex
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


PR_SET_CHILD_SUBREAPER = 36
WORKER_IMPORTS = """import json, os, signal
from pathlib import Path
"""
GRACEFUL_WORKER = """import time

def cleanup(signum, frame):
    # Give a shell leader time to exit before its child removes the marker.
    time.sleep(0.03)
    Path('cleanup.marker').unlink()
    raise SystemExit(0)

signal.signal(signal.SIGTERM, cleanup)
Path('cleanup.marker').touch()
"""
PROCESS_TREE = """
child = os.fork()
if child == 0:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    Path('descendant.ready').touch()
    while True:
        signal.pause()
ready = Path('ready.json.new')
ready.write_text(json.dumps([os.getpid(), child]))
ready.replace('ready.json')
while True:
    signal.pause()
"""
STUBBORN_LEADER = """
signal.signal(signal.SIGTERM, signal.SIG_IGN)
Path('ready.json').touch()
while True:
    signal.pause()
"""
NON_CHILD_GROUP_MEMBER = """
# Keep the descendant in the original group under a parent in a new session.
leader = os.getpid()
read_end, write_end = os.pipe()
parent = os.fork()
if parent == 0:
    child = os.fork()
    if child == 0:
        os.close(read_end)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        os.write(write_end, b'1')
        os.close(write_end)
        while True:
            signal.pause()
    os.close(write_end)
    os.setsid()
    assert os.read(read_end, 1) == b'1'
    os.close(read_end)
    ready = Path('ready.json.new')
    ready.write_text(json.dumps([leader, os.getpid(), child]))
    ready.replace('ready.json')
    _, status = os.waitpid(child, 0)
    if os.waitstatus_to_exitcode(status) == -signal.SIGKILL:
        Path('child.killed').touch()
    while True:
        signal.pause()
os.close(read_end)
os.close(write_end)
while True:
    signal.pause()
"""


def require(condition, message):
    """Make failed containment observable rather than relying on an init."""
    if not condition:
        raise AssertionError(message)


def string(value):
    """Encode one documented protocol string, not shell source."""
    data = os.fsencode(value)
    return struct.pack(">I", len(data)) + data


def request(kind, version, worker, directory):
    """Exercise both public request styles with the same descendant fixture."""
    if kind == "shell":
        # The trailing command keeps Bash as leader, with Python beneath it.
        payload = string(shlex.join([sys.executable, str(worker)]) + "; :")
        payload += string(directory) + struct.pack(">q", -1)
        message = 1
    else:
        payload = string(sys.executable) + struct.pack(">I", 1)
        payload += string(worker)
        payload += struct.pack(">I", 0) + string(directory)
        payload += b"\x00\x00" + struct.pack(">q", -1)
        message = 2
    header = struct.pack(">4sHHI", b"SPWN", version, message, len(payload))
    return header + payload


def wait_until(predicate, manager, message):
    """Bound fixture startup and fail if the manager dies before readiness."""
    deadline = time.monotonic() + 5
    while not predicate():
        require(manager.poll() is None, message + ": manager exited")
        require(time.monotonic() < deadline, message + ": timed out")
        time.sleep(0.01)


def collect_children():
    """Collect every adopted descendant, never the already waited manager."""
    adopted = []
    deadline = time.monotonic() + 5
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return adopted
        if pid:
            adopted.append(pid)
        else:
            require(time.monotonic() < deadline, "live adopted descendant")
            time.sleep(0.01)


def connect_when_ready(connection, address):
    """Use a short socket address and restore cwd on every return or error."""
    # This sequential harness has no competing process-wide cwd consumer.
    with chdir(address.parent):
        try:
            connection.connect(address.name)
            return True
        except (FileNotFoundError, ConnectionRefusedError):
            return False


def check_socket_paths():
    """Pin long-parent connections and cwd restoration on every outcome."""
    original = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="spawn-socket-") as temporary:
        directory = Path(temporary) / ("long-directory-" * 12)
        directory.mkdir(mode=0o700)
        address = directory / "manager.sock"
        try:
            # Independent control: this absolute address really is too long.
            with socket.socket(socket.AF_UNIX) as connection:
                try:
                    connection.connect(str(address))
                except OSError as error:
                    require(str(error) == "AF_UNIX path too long",
                            "socket fixture does not exceed the path limit")
                else:
                    raise AssertionError("absolute socket path was accepted")

            with socket.socket(socket.AF_UNIX) as server:
                server.settimeout(5)
                with socket.socket(socket.AF_UNIX) as connection:
                    require(not connect_when_ready(connection, address),
                            "missing socket unexpectedly connected")
                require(Path.cwd() == original, "missing socket changed cwd")

                with chdir(directory):
                    server.bind(address.name)
                with socket.socket(socket.AF_UNIX) as connection:
                    require(not connect_when_ready(connection, address),
                            "unlistening socket unexpectedly connected")
                require(Path.cwd() == original, "refused socket changed cwd")

                server.listen(1)
                with socket.socket(socket.AF_UNIX) as connection:
                    connection.settimeout(5)
                    require(connect_when_ready(connection, address),
                            "relative socket connection failed")
                    accepted, _ = server.accept()
                    accepted.close()
                require(Path.cwd() == original, "successful socket changed cwd")

                with socket.socket(socket.AF_UNIX) as connection:
                    connection.close()
                    try:
                        connect_when_ready(connection, address)
                    except OSError as error:
                        require(error.errno == errno.EBADF,
                                "unexpected closed-socket error")
                    else:
                        raise AssertionError("closed socket was accepted")
                require(Path.cwd() == original, "socket exception changed cwd")
        finally:
            # Rescue comes after the assertions, so it cannot mask a leak.
            os.chdir(original)
    print("PASS signal fixture: relative sockets and cwd restoration",
          flush=True)


def direct_children():
    """List our children even on kernels without the procfs children file."""
    pid = os.getpid()
    children = Path(f"/proc/{pid}/task/{pid}/children")
    try:
        return [int(value) for value in children.read_text().split()]
    except FileNotFoundError:
        # The single-threaded harness is the only waiter for these processes.
        children = []
        for status in Path("/proc").glob("[0-9]*/status"):
            try:
                lines = status.read_text(errors="replace").splitlines()
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
            if any(line.startswith("PPid:") and int(line.split()[1]) == pid
                   for line in lines):
                children.append(int(status.parent.name))
        return children


def recover(manager):
    """Kill and reap private test subjects even when the assertion fails."""
    if manager.poll() is None:
        manager.kill()
        manager.wait(timeout=5)
    # No other subprocess is active. Unreaped children cannot reuse a PID.
    # Repeat: killing an adopted parent can expose another live generation.
    deadline = time.monotonic() + 5
    while True:
        for pid in direct_children():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        require(time.monotonic() < deadline, "private recovery timed out")
        time.sleep(0.01)


def check_recovery():
    """Reap three generations, including children adopted during cleanup."""
    with tempfile.TemporaryDirectory(prefix="spawn-recovery-") as temporary:
        directory = Path(temporary)
        worker = directory / "worker.py"
        worker.write_text(WORKER_IMPORTS + PROCESS_TREE)
        manager = subprocess.Popen(
            ["/bin/bash", "-c",
             shlex.join([sys.executable, str(worker)]) + "; :"],
            cwd=directory, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            ready = directory / "ready.json"
            wait_until(ready.is_file, manager, "recovery fixture not ready")
            members = json.loads(ready.read_text())
            require(len(members) == 2, "recovery fixture lacks generations")
            for pid in members:
                os.kill(pid, 0)
            recover(manager)
            require(not direct_children(),
                    "recovery returned with unreaped private children")
        finally:
            # Independent rescue must not depend on the helper under test.
            if manager.poll() is None:
                manager.kill()
                manager.wait(timeout=5)
            deadline = time.monotonic() + 5
            while True:
                for pid in direct_children():
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                try:
                    os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    break
                require(time.monotonic() < deadline,
                        "recovery rescue timed out")
                time.sleep(0.01)
    print("PASS signal fixture: newly adopted recovery children", flush=True)


@contextmanager
def running_request(executable, version, kind, source):
    """Start one disposable manager and a request confirmed ready to cancel."""
    with tempfile.TemporaryDirectory(prefix="spawn-reaping-") as temporary:
        directory = Path(temporary)
        worker = directory / "worker.py"
        worker.write_text(WORKER_IMPORTS + source)
        with (directory / "manager.log").open("wb") as output:
            manager = subprocess.Popen(
                [str(executable), "8192", "manager.sock"], cwd=directory,
                stdout=output, stderr=subprocess.STDOUT)
            try:
                with socket.socket(socket.AF_UNIX) as connection:
                    connection.settimeout(5)
                    wait_until(lambda: connect_when_ready(
                        connection, directory / "manager.sock"),
                        manager, "manager socket not ready")
                    connection.sendall(
                        request(kind, version, worker, directory))
                    wait_until((directory / "ready.json").is_file, manager,
                               "request not ready")
                    yield directory, manager
            finally:
                recover(manager)


def shutdown(manager, termination):
    """Check normal manager exit before the harness can rescue any child."""
    manager.send_signal(termination)
    require(manager.wait(timeout=3) == 0,
            "catchable shutdown did not complete normally")


def exercise(executable, version, kind, termination):
    """Detect orphan zombies independently of the surrounding PID 1 behavior."""
    with running_request(executable, version, kind,
                         GRACEFUL_WORKER + PROCESS_TREE) as (directory, manager):
        wait_until((directory / "descendant.ready").is_file,
                   manager, "SIGTERM-ignoring descendant not ready")
        marker = directory / "cleanup.marker"
        require(marker.is_file(), "cleanup marker was not created")
        members = json.loads((directory / "ready.json").read_text())
        require(len(members) == 2, "missing descendant fixture")
        for pid in members:
            os.kill(pid, 0)
        shutdown(manager, termination)
        require(not marker.exists(),
                f"{kind}/{termination.name} interrupted cleanup")
        adopted = collect_children()
        require(not adopted,
                f"{kind}/{termination.name} left adopted children: {adopted}")
    print(f"PASS signal reaping: {kind}/{termination.name}", flush=True)


def check_stubborn_leader(executable, version):
    """Force the shutdown hook to release the executor's unlimited waitid."""
    with running_request(executable, version, "exec",
                         STUBBORN_LEADER) as (_, manager):
        shutdown(manager, signal.SIGTERM)
        require(not collect_children(), "manager left its stubborn leader")
    print("PASS signal reaping: unlimited SIGTERM-ignoring leader", flush=True)


def check_non_child_group_member(executable, version):
    """Require escalation even when the manager has no child left to wait for."""
    with running_request(executable, version, "exec",
                         NON_CHILD_GROUP_MEMBER) as (directory, manager):
        leader, parent, child = json.loads((directory / "ready.json").read_text())
        require(os.getpgid(parent) == parent and os.getpgid(child) == leader,
                "fixture must retain the child in its original group")
        shutdown(manager, signal.SIGTERM)

        # Only the escaped parent can wait for this child. Its receipt precedes
        # recovery so cleaning up the test cannot hide a missed group signal.
        receipt = directory / "child.killed"
        deadline = time.monotonic() + 3
        while not receipt.is_file():
            require(time.monotonic() < deadline,
                    "manager left the non-child group member alive")
            time.sleep(0.01)
        os.kill(parent, 0)
    print("PASS signal reaping: in-group child of escaped parent", flush=True)


def main():
    """Own adopted children so tests can detect leaks and recover fixtures."""
    executable = Path(sys.argv[1]).resolve(strict=True)
    version = int(sys.argv[2])
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0,
            "cannot enable test subreaper")
    check_socket_paths()
    check_recovery()
    for kind in ("shell", "exec"):
        for termination in (signal.SIGINT, signal.SIGTERM):
            exercise(executable, version, kind, termination)
    check_stubborn_leader(executable, version)
    check_non_child_group_member(executable, version)


if __name__ == "__main__":
    main()
