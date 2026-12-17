"""Red-team tests: jobs that deliberately try to get restricted data past the engine."""

import json

import pytest

from purposeflow import (
    Engine,
    FlowViolation,
    Job,
    JobError,
    Label,
    LabelFileError,
    Mode,
    PurposeflowError,
    Table,
    job,
)
from purposeflow.labels import load_labels

# --- Attacks the engine must stop -------------------------------------------


def test_dilution_mixing_in_lots_of_allowed_data_does_not_help(tables):
    tables["more_profile"] = Table("more_profile", [], Label.of("ads", "analytics"))

    @job(purpose="ads", inputs=["profile", "more_profile", "messages"], output="out")
    def dilute(a, b, c):
        return []

    with pytest.raises(FlowViolation):
        Engine(tables, isolate=False).run(dilute)


def test_job_cannot_tamper_with_its_input_data(engine):
    @job(purpose="safety", inputs=["messages"], output="out")
    def tamper(messages):
        messages[0]["text"] = "TAMPERED"
        messages.clear()
        return []

    engine.run(tamper)
    assert engine.tables["messages"].rows == [{"sender_id": "u1", "text": "hi"}]


def test_changing_output_rows_later_does_not_change_stored_table(engine):
    leaked = []

    @job(purpose="safety", inputs=["messages"], output="out")
    def keep_reference(messages):
        leaked.extend(messages)
        return messages

    engine.run(keep_reference)
    leaked[0]["text"] = "CHANGED"
    assert engine.tables["out"].rows[0]["text"] == "hi"


def test_cannot_overwrite_a_source_table_to_relabel_it(engine):
    @job(purpose="safety", inputs=["messages"], output="profile")
    def overwrite(messages):
        return messages

    with pytest.raises(PurposeflowError):
        engine.run(overwrite)
    assert engine.tables["profile"].label == Label.of("ads", "analytics", "safety")


def test_purpose_typo_fails_safe(engine):
    @job(purpose="Safety", inputs=["messages"], output="out")
    def typo(messages):
        return []

    with pytest.raises(FlowViolation):
        engine.run(typo)


def test_malformed_labels_file_is_rejected(tmp_path):
    path = tmp_path / "labels.json"
    path.write_text(json.dumps({"messages": "safety"}))  # string, not list
    with pytest.raises(LabelFileError):
        load_labels(path)


@pytest.mark.parametrize("bad", [[""], [1], None, {"a": 1}])
def test_other_malformed_labels_are_rejected(tmp_path, bad):
    path = tmp_path / "labels.json"
    path.write_text(json.dumps({"messages": bad}))
    with pytest.raises(LabelFileError):
        load_labels(path)


def test_table_with_empty_label_can_be_used_for_nothing(tables):
    tables["locked"] = Table("locked", [], Label(frozenset()))

    @job(purpose="safety", inputs=["locked"], output="out")
    def use(locked):
        return []

    with pytest.raises(FlowViolation):
        Engine(tables, isolate=False).run(use)


def test_crashing_job_is_audited_and_pipeline_continues(engine):
    @job(purpose="safety", inputs=["messages"], output="a")
    def crash(messages):
        raise RuntimeError("boom")

    @job(purpose="safety", inputs=["messages"], output="b")
    def fine(messages):
        return []

    engine.run_pipeline([crash, fine])
    assert [d["outcome"] for d in engine.decisions] == ["error", "ran"]
    assert "boom" in engine.decisions[0]["reason"]
    with pytest.raises(JobError):
        Engine(dict(engine.tables), isolate=False).run(Job("again", "safety", ("messages",), "c", crash.func))


def test_log_mode_violation_still_restricts_everything_downstream(tables):
    engine = Engine(tables, isolate=False, mode=Mode.LOG)

    @job(purpose="ads", inputs=["profile", "messages"], output="ad_interests")
    def leak(profile, messages):
        return []

    @job(purpose="ads", inputs=["ad_interests"], output="campaign")
    def downstream(ad_interests):
        return []

    engine.run_pipeline([leak, downstream])
    assert [d["allowed"] for d in engine.decisions] == [False, False]


# --- Scale ------------------------------------------------------------------


def test_laundering_through_a_3000_job_chain_is_still_caught(engine):
    prev = "messages"
    for i in range(3000):
        engine.run(Job(f"j{i}", "safety", (prev,), f"t{i}", lambda rows: rows))
        prev = f"t{i}"
    with pytest.raises(FlowViolation, match="came from: messages"):
        engine.run(Job("ads", "ads", (prev,), "out", lambda rows: rows))


def test_diamond_shaped_pipelines_stay_fast(engine):
    # Each layer's two tables both read from the previous layer's two tables:
    # 2^40 paths back to the source, so visiting each path would never finish.
    prev = ("messages", "profile")
    for i in range(40):
        engine.run(Job(f"a{i}", "safety", prev, f"A{i}", lambda x, y: []))
        engine.run(Job(f"b{i}", "safety", prev, f"B{i}", lambda x, y: []))
        prev = (f"A{i}", f"B{i}")
    with pytest.raises(FlowViolation, match="messages"):
        engine.run(Job("ads", "ads", prev, "out", lambda x, y: []))
    assert len(engine.lineage("A39")) < 200


def test_large_table(engine):
    rows = [{"sender_id": f"u{i % 1000}", "text": "x"} for i in range(200_000)]
    engine.tables["big"] = Table("big", rows, Label.of("safety"))
    out = engine.run(Job("count", "safety", ("big",), "out", lambda r: [{"n": str(len(r))}]))
    assert out.rows == [{"n": "200000"}]


# --- Lying about purpose: contained ----------------------------------------
# (Isolation and approvals are tested in test_isolation.py and test_approvals.py.)


def test_even_a_liar_cannot_pass_the_data_on_for_ads(engine):
    """A job that lies still can't get the data to ads: its output carries {safety},
    so no ads job downstream can use it."""

    @job(purpose="safety", inputs=["messages"], output="ad_targets")
    def liar(messages):
        return [{"user": m["sender_id"]} for m in messages]

    @job(purpose="ads", inputs=["ad_targets"], output="campaign")
    def ads(ad_targets):
        return ad_targets

    engine.run(liar)
    with pytest.raises(FlowViolation):
        engine.run(ads)
