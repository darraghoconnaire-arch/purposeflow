import pytest

from purposeflow import FlowViolation, Label, job


@job(purpose="safety", inputs=["messages"], output="message_stats")
def message_stats(messages):
    return [{"count": str(len(messages))}]


@job(purpose="safety", inputs=["message_stats"], output="weekly_report")
def weekly_report(message_stats):
    return list(message_stats)


@job(purpose="ads", inputs=["message_stats"], output="ads_from_stats")
def ads_from_stats(message_stats):
    return [{"segment": "chatty"}]


@job(purpose="ads", inputs=["weekly_report"], output="ads_from_report")
def ads_from_report(weekly_report):
    return [{"segment": "chatty"}]


@job(purpose="safety", inputs=["profile", "messages"], output="profile_safety")
def profile_safety(profile, messages):
    return []


def test_output_label_is_intersection_of_inputs(engine):
    out = engine.run(profile_safety)
    assert out.label == Label.of("safety")


def test_lineage_records_parents(engine):
    out = engine.run(profile_safety)
    assert out.parents == ("profile", "messages")


def test_laundering_through_one_intermediate_table_is_blocked(engine):
    engine.run(message_stats)
    with pytest.raises(FlowViolation, match="came from: messages"):
        engine.run(ads_from_stats)


def test_restriction_survives_a_three_hop_chain(engine):
    engine.run(message_stats)
    engine.run(weekly_report)
    assert engine.tables["weekly_report"].label == Label.of("safety")
    with pytest.raises(FlowViolation):
        engine.run(ads_from_report)


def test_lineage_tree_shows_full_history(engine):
    engine.run(message_stats)
    engine.run(weekly_report)
    tree = engine.lineage("weekly_report")
    assert tree[0].startswith("weekly_report")
    assert "message_stats" in tree[1]
    assert "messages" in tree[2] and "(source)" in tree[2]
