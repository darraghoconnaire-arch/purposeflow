import pytest

from purposeflow import Engine, FlowViolation, Mode, PurposeflowError, UnknownTableError, job


@job(purpose="safety", inputs=["messages"], output="spam_flags")
def detect_spam(messages):
    return [{"flag": "ok"} for _ in messages]


@job(purpose="ads", inputs=["profile", "messages"], output="ad_interests")
def build_ad_interests(profile, messages):
    return [{"interest": "travel"}]


def test_allowed_job_runs_and_creates_output(engine):
    out = engine.run(detect_spam)
    assert out.rows == [{"flag": "ok"}]
    assert "spam_flags" in engine.tables


def test_forbidden_job_is_blocked_and_creates_nothing(engine):
    with pytest.raises(FlowViolation):
        engine.run(build_ad_interests)
    assert "ad_interests" not in engine.tables


def test_log_mode_runs_forbidden_job_but_records_violation(tables):
    engine = Engine(isolate=False, tables=tables, mode=Mode.LOG)
    engine.run(build_ad_interests)
    assert "ad_interests" in engine.tables
    [entry] = engine.decisions
    assert entry["allowed"] is False
    assert entry["outcome"] == "ran_with_violation"


def test_unknown_input_table_is_a_clear_error(engine):
    @job(purpose="safety", inputs=["does_not_exist"], output="x")
    def bad(rows):
        return rows

    with pytest.raises(UnknownTableError, match="does_not_exist"):
        engine.run(bad)


def test_job_cannot_overwrite_an_existing_table(engine):
    @job(purpose="safety", inputs=["messages"], output="messages")
    def overwrite(messages):
        return []

    with pytest.raises(PurposeflowError, match="overwrite"):
        engine.run(overwrite)


def test_job_only_receives_the_tables_it_declared(engine):
    seen = {}

    @job(purpose="safety", inputs=["messages"], output="peek")
    def peek(*args):
        seen["count"] = len(args)
        return []

    engine.run(peek)
    assert seen["count"] == 1


def test_job_must_declare_at_least_one_input():
    with pytest.raises(ValueError):
        job(purpose="ads", inputs=[], output="x")


def test_blocked_reason_names_the_restricting_table(engine):
    with pytest.raises(FlowViolation, match="messages"):
        engine.run(build_ad_interests)


def test_pipeline_continues_after_a_blocked_job(engine):
    engine.run_pipeline([build_ad_interests, detect_spam])
    outcomes = [d["outcome"] for d in engine.decisions]
    assert outcomes == ["blocked", "ran"]


def test_job_needing_a_blocked_jobs_output_is_skipped_not_crashed(engine):
    @job(purpose="safety", inputs=["ad_interests"], output="report")
    def report(ad_interests):
        return []

    engine.run_pipeline([build_ad_interests, report, detect_spam])
    outcomes = [d["outcome"] for d in engine.decisions]
    assert outcomes == ["blocked", "skipped", "ran"]
    assert "build_ad_interests" in engine.decisions[1]["reason"]
