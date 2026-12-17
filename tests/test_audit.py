import json

import pytest

from purposeflow import AuditLog, Engine, FlowViolation, job

REQUIRED = {"time", "job", "purpose", "inputs", "combined_label", "allowed", "mode", "outcome", "reason"}


@job(purpose="safety", inputs=["messages"], output="ok_out")
def allowed_job(messages):
    return []


@job(purpose="ads", inputs=["messages"], output="bad_out")
def forbidden_job(messages):
    return []


def test_every_decision_writes_exactly_one_line(tables, tmp_path):
    path = tmp_path / "audit.jsonl"
    engine = Engine(isolate=False, tables=tables, audit=AuditLog(path))
    engine.run(allowed_job)
    with pytest.raises(FlowViolation):
        engine.run(forbidden_job)
    lines = path.read_text().splitlines()
    assert len(lines) == 2


def test_each_line_is_valid_json_with_all_fields(tables, tmp_path):
    path = tmp_path / "audit.jsonl"
    engine = Engine(isolate=False, tables=tables, audit=AuditLog(path))
    engine.run_pipeline([allowed_job, forbidden_job])
    for line in path.read_text().splitlines():
        assert REQUIRED <= json.loads(line).keys()


def test_reason_names_the_forbidden_purpose(tables):
    engine = Engine(isolate=False, tables=tables)
    engine.run_pipeline([forbidden_job])
    assert "'ads' is not allowed" in engine.decisions[0]["reason"]


def test_audit_log_appends_and_never_overwrites(tables, tmp_path):
    path = tmp_path / "audit.jsonl"
    Engine(isolate=False, tables=dict(tables), audit=AuditLog(path)).run(allowed_job)
    Engine(isolate=False, tables=dict(tables), audit=AuditLog(path)).run(allowed_job)
    assert len(path.read_text().splitlines()) == 2
