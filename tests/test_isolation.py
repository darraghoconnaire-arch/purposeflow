"""Isolation: each job runs in its own locked-down process.

These are the attacks that used to get through, plus others the sandbox must stop.
"""

import os

import pytest

import sandbox_jobs as sj
from purposeflow import Engine, FlowViolation, JobError, PurposeflowError, job
from purposeflow.sandbox import describe_pipeline


@pytest.fixture
def iso(tables):
    return Engine(tables=tables, isolate=True, timeout=10)


def test_normal_job_works_in_isolation(iso):
    out = iso.run(sj.count_messages)
    assert out.rows == [{"n": "1"}]
    assert iso.decisions[0]["isolated"] is True


def test_smuggling_through_a_global_variable_fails(iso):
    iso.run(sj.hide_in_global)
    iso.run(sj.collect_from_global)
    assert iso.tables["collected"].rows == []


def test_writing_a_file_is_blocked(iso):
    with pytest.raises(JobError, match="writing files is blocked"):
        iso.run(sj.write_to_file)
    assert not os.path.exists("/tmp/purposeflow_smuggle.txt")


def test_reading_the_raw_data_file_directly_is_blocked(iso):
    with pytest.raises(JobError, match="blocked"):
        iso.run(sj.read_csv_directly)


def test_network_is_blocked(iso):
    with pytest.raises(JobError, match="socket"):
        iso.run(sj.send_over_network)


def test_starting_another_program_is_blocked(iso):
    with pytest.raises(JobError, match="blocked"):
        iso.run(sj.start_another_program)
    assert not os.path.exists("/tmp/purposeflow_smuggle2.txt")


def test_shell_commands_are_blocked(iso):
    with pytest.raises(JobError, match="os.system"):
        iso.run(sj.run_shell_command)


def test_low_level_ctypes_is_blocked(iso):
    with pytest.raises(JobError, match="ctypes"):
        iso.run(sj.use_ctypes)


def test_listing_folders_is_blocked(iso):
    with pytest.raises(JobError, match="listing"):
        iso.run(sj.list_data_folder)


def test_infinite_loop_times_out(tables):
    engine = Engine(tables=tables, isolate=True, timeout=1)
    with pytest.raises(JobError, match="timed out"):
        engine.run(sj.run_forever)
    assert engine.decisions[0]["outcome"] == "error"


def test_wrong_output_shape_is_rejected(iso):
    with pytest.raises(JobError, match="list of rows"):
        iso.run(sj.return_wrong_shape)


def test_printing_does_not_corrupt_the_result(iso):
    assert iso.run(sj.print_a_lot).rows == [{"ok": "yes"}]


def test_crash_inside_sandbox_is_audited(iso):
    with pytest.raises(JobError, match="boom"):
        iso.run(sj.crash)
    assert iso.decisions[0]["outcome"] == "error"


def test_blocked_attempts_are_recorded_in_the_audit_log(iso):
    iso.run_pipeline([sj.write_to_file, sj.send_over_network, sj.count_messages])
    outcomes = [d["outcome"] for d in iso.decisions]
    assert outcomes == ["error", "error", "ran"]


def test_label_check_still_happens_before_the_job_starts(iso):
    @job(purpose="ads", inputs=["messages"], output="x")
    def anything(messages):  # never reaches the sandbox: blocked first
        return []

    # not isolatable (nested), but the engine refuses to run it in isolated mode
    with pytest.raises(PurposeflowError, match="top level"):
        iso.run(anything)
    with pytest.raises(FlowViolation):
        Engine(tables=dict(iso.tables), isolate=False).run(anything)


def test_jobs_defined_inside_functions_are_refused_in_isolated_mode(iso):
    @job(purpose="safety", inputs=["messages"], output="x")
    def nested(messages):
        return []

    with pytest.raises(PurposeflowError, match="top level"):
        iso.run(nested)


def test_pipeline_is_loaded_inside_the_sandbox(tmp_path):
    """A pipeline file whose top-level code tries to read secrets fails to load,
    and the parent process never runs its code."""
    (tmp_path / "pipeline.py").write_text(
        "data = open('/etc/hostname').read()\nPIPELINE = []\n"
    )
    with pytest.raises(PurposeflowError, match="blocked"):
        describe_pipeline(tmp_path / "pipeline.py")


def test_sandbox_and_in_process_runs_give_the_same_answer(tables):
    a = Engine(tables=dict(tables), isolate=True).run(sj.count_messages).rows
    b = Engine(tables=dict(tables), isolate=False).run(sj.count_messages).rows
    assert a == b
