"""Approvals: a lie about purpose needs a named reviewer to sign it off,
and any change to a job's code after approval is caught."""

import json
import shutil
from pathlib import Path

import pytest

from purposeflow import Approval, ApprovalFileError, Engine, FlowViolation, job, load_approvals
from purposeflow.cli import main
from purposeflow.fingerprint import fingerprint_func

DEMO = Path(__file__).parent.parent / "examples" / "messaging_demo"


@job(purpose="safety", inputs=["messages"], output="spam")
def detect(messages):
    return []


def approval_for(j, **overrides):
    fields = dict(purpose=j.purpose, sha256=fingerprint_func(j.func), approved_by="Reviewer", approved_at="now")
    fields.update(overrides)
    return Approval(**fields)


def test_approved_job_runs_and_records_reviewer(tables):
    engine = Engine(tables, isolate=False, approvals={"detect": approval_for(detect)})
    engine.run(detect)
    assert engine.decisions[0]["approved_by"] == "Reviewer"
    assert len(engine.decisions[0]["code_sha256"]) == 64


def test_unapproved_job_is_blocked(tables):
    engine = Engine(tables, isolate=False, approvals={})
    with pytest.raises(FlowViolation, match="not been approved"):
        engine.run(detect)


def test_purpose_changed_after_approval_is_blocked(tables):
    engine = Engine(tables, isolate=False, approvals={"detect": approval_for(detect, purpose="fraud")})
    with pytest.raises(FlowViolation, match="approved for 'fraud'"):
        engine.run(detect)


def test_code_changed_after_approval_is_blocked(tables):
    engine = Engine(tables, isolate=False, approvals={"detect": approval_for(detect, sha256="0" * 64)})
    with pytest.raises(FlowViolation, match="code has changed"):
        engine.run(detect)


def test_approval_does_not_override_labels(tables):
    @job(purpose="ads", inputs=["messages"], output="ads")
    def ads_on_messages(messages):
        return []

    engine = Engine(tables, isolate=False, approvals={"ads_on_messages": approval_for(ads_on_messages)})
    with pytest.raises(FlowViolation, match="'ads' is not allowed"):
        engine.run(ads_on_messages)


def test_fingerprint_covers_the_job_line():
    @job(purpose="safety", inputs=["messages"], output="a")
    def f(messages):
        return []

    @job(purpose="ads", inputs=["messages"], output="a")
    def g(messages):
        return []

    assert fingerprint_func(f.func) != fingerprint_func(g.func)


def test_malformed_approvals_file_is_rejected(tmp_path):
    path = tmp_path / "approvals.json"
    path.write_text(json.dumps({"detect": {"purpose": "safety"}}))
    with pytest.raises(ApprovalFileError):
        load_approvals(path)


@pytest.fixture
def demo_copy(tmp_path):
    dest = tmp_path / "demo"
    shutil.copytree(DEMO, dest)
    return dest


def test_demo_jobs_are_all_approved(demo_copy, capsys):
    main(["run", str(demo_copy)])
    out = capsys.readouterr().out
    assert "6 job(s) approved" in out
    assert out.count("approved by Demo Reviewer") == 6


def test_editing_a_job_after_approval_blocks_it(demo_copy, capsys):
    """Someone quietly changes detect_spam to also collect travel interests."""
    pipeline = demo_copy / "pipeline.py"
    pipeline.write_text(
        pipeline.read_text().replace(
            'SPAM_WORDS = {"free", "prize", "click", "win"}\n\n\n@job(purpose="safety", inputs=["messages"], output="spam_flags")\ndef detect_spam(messages):\n',
            'SPAM_WORDS = {"free", "prize", "click", "win"}\n\n\n@job(purpose="safety", inputs=["messages"], output="spam_flags")\ndef detect_spam(messages):\n    interests = [m for m in messages if "lisbon" in m["text"].lower()]\n',
        )
    )
    main(["run", str(demo_copy)])
    out = capsys.readouterr().out
    assert "BLOCKED   detect_spam" in out
    assert "code has changed since Demo Reviewer approved it" in out


def test_cli_approve_then_run(demo_copy, capsys):
    (demo_copy / "approvals.json").unlink()
    assert main(["approve", str(demo_copy), "detect_spam", "--by", "Alex", "--note", "spam filter"]) == 0
    main(["run", str(demo_copy)])
    out = capsys.readouterr().out
    assert "ALLOWED   detect_spam  [purpose: safety]  (approved by Alex)" in out
    assert "BLOCKED   fraud_score" in out  # not approved yet
    assert "not been approved" in out


def test_approve_needs_a_name(demo_copy):
    assert main(["approve", str(demo_copy), "detect_spam", "--by", "  "]) == 2
