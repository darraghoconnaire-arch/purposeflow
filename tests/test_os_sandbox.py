"""The operating-system layer, tested ON ITS OWN.

These tests switch the Python audit hook off, so the only thing standing
between each malicious job and the data is the OS sandbox (bubblewrap on
Linux), the resource limits and the clean environment. This proves the
layers are independent: if one fails, the next still holds.
"""

import os
import socket

import pytest

import purposeflow.sandbox as sb
import sandbox_jobs as sj
from purposeflow import Engine, JobError, PurposeflowError
from purposeflow.sandbox import os_sandbox_status, run_isolated

needs_os_sandbox = pytest.mark.skipif(
    not os_sandbox_status().ok, reason=f"no working OS sandbox here: {os_sandbox_status().reason}"
)


def run_without_hook(job, rows, os_sandbox="required"):
    return run_isolated(job, [rows], timeout=10, os_sandbox=os_sandbox, _audit_hook=False)


MSG = [{"sender_id": "u1", "text": "hi"}]


# ---- OS sandbox alone -------------------------------------------------------


@needs_os_sandbox
def test_normal_job_works_inside_os_sandbox():
    rows, layers = run_isolated(sj.count_messages, [MSG], os_sandbox="required")
    assert rows == [{"n": "1"}]
    assert layers[0] in ("bubblewrap", "seatbelt")
    assert "audit-hook" in layers


@needs_os_sandbox
def test_os_layer_alone_stops_reading_the_data_file():
    with pytest.raises(JobError, match="FileNotFoundError|PermissionError"):
        run_without_hook(sj.os_read_data_file, MSG)


@needs_os_sandbox
def test_os_layer_alone_stops_listing_the_home_folder():
    rows_or_error = None
    try:
        rows_or_error, _ = run_without_hook(sj.os_list_home, MSG)
    except JobError:
        return  # blocked outright: fine
    real_home = set(os.listdir(os.path.expanduser("~")))
    assert not real_home & {r["f"] for r in rows_or_error}


@needs_os_sandbox
def test_os_layer_alone_stops_writing_to_home():
    target = os.path.expanduser("~/purposeflow_os_smuggle.txt")
    with pytest.raises(JobError):
        run_without_hook(sj.os_write_home_file, MSG)
    assert not os.path.exists(target)


@needs_os_sandbox
def test_os_layer_alone_stops_network():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        with pytest.raises(JobError):
            run_without_hook(sj.os_connect, [{"port": str(port)}])
    finally:
        listener.close()


# ---- resource limits and clean environment (work with or without OS sandbox)


@pytest.mark.parametrize("os_mode", ["off", pytest.param("required", marks=needs_os_sandbox)])
def test_file_writes_are_blocked_even_in_tmp(os_mode):
    with pytest.raises(JobError):
        run_without_hook(sj.os_write_tmp_file, MSG, os_sandbox=os_mode)
    assert not os.path.exists("/tmp/purposeflow_os_tmp.txt") or os.path.getsize("/tmp/purposeflow_os_tmp.txt") == 0


@pytest.mark.parametrize("os_mode", ["off", pytest.param("required", marks=needs_os_sandbox)])
def test_jobs_cannot_see_environment_variables(os_mode, monkeypatch):
    monkeypatch.setenv("PURPOSEFLOW_TEST_SECRET", "api-key-123")
    rows, layers = run_without_hook(sj.os_read_env, MSG, os_sandbox=os_mode)
    assert rows == [{"secret": ""}]
    assert "clean-environment" in layers


@pytest.mark.skipif(not os.uname().sysname == "Linux", reason="memory limit is enforced on Linux")
def test_memory_limit_stops_a_memory_bomb():
    with pytest.raises(JobError, match="MemoryError|failed"):
        run_without_hook(sj.os_memory_bomb, MSG, os_sandbox="off")


# ---- modes and self-test ----------------------------------------------------


@pytest.fixture
def no_os_sandbox(monkeypatch):
    monkeypatch.setattr(sb, "os_sandbox_status", lambda: sb.OSSandboxStatus(None, False, "pretend: none here"))


def test_required_mode_refuses_to_run_without_an_os_sandbox(no_os_sandbox, tables):
    engine = Engine(tables, os_sandbox="required")
    with pytest.raises(PurposeflowError, match="required but unavailable"):
        engine.run(sj.count_messages)


def test_auto_mode_still_runs_with_other_layers_and_records_it(no_os_sandbox, tables):
    engine = Engine(tables, os_sandbox="auto")
    engine.run(sj.count_messages)
    layers = engine.decisions[0]["sandbox_layers"]
    assert "bubblewrap" not in layers and "seatbelt" not in layers
    assert "audit-hook" in layers


def test_invalid_mode_is_rejected(tables):
    with pytest.raises(PurposeflowError, match="os_sandbox"):
        Engine(tables, os_sandbox="maybe").run(sj.count_messages)


def test_self_test_rejects_a_sandbox_that_blocks_nothing(monkeypatch):
    monkeypatch.setattr(sb, "_os_wrapper", lambda expose: ("fake", []))
    sb.os_sandbox_status.cache_clear()
    try:
        status = sb.os_sandbox_status()
        assert not status.ok
        assert "did not block" in status.reason
    finally:
        sb.os_sandbox_status.cache_clear()


@needs_os_sandbox
def test_layers_are_written_to_the_audit_log(tables):
    engine = Engine(tables, os_sandbox="required")
    engine.run(sj.count_messages)
    layers = engine.decisions[0]["sandbox_layers"]
    assert layers[0] in ("bubblewrap", "seatbelt")
    assert {"separate-process", "clean-environment", "audit-hook"} <= set(layers)


@pytest.mark.skipif(
    os.environ.get("PURPOSEFLOW_REQUIRE_OS_SANDBOX") != "1",
    reason="only enforced where PURPOSEFLOW_REQUIRE_OS_SANDBOX=1 (e.g. in CI)",
)
def test_os_sandbox_is_available_where_required():
    status = os_sandbox_status()
    assert status.ok, status.reason
