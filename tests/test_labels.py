import json

import pytest

from purposeflow import Label, combine
from purposeflow.labels import load_labels


def test_intersection_keeps_only_shared_purposes():
    assert combine([Label.of("ads", "safety"), Label.of("safety")]) == Label.of("safety")


def test_no_overlap_gives_empty_label_that_allows_nothing():
    result = combine([Label.of("ads"), Label.of("safety")])
    assert result.purposes == frozenset()
    assert not result.allows("ads")
    assert not result.allows("safety")


def test_combining_one_label_returns_it_unchanged():
    assert combine([Label.of("fraud", "billing")]) == Label.of("fraud", "billing")


def test_combining_nothing_is_an_error():
    with pytest.raises(ValueError):
        combine([])


def test_combining_never_adds_purposes():
    a, b = Label.of("ads", "safety", "analytics"), Label.of("safety", "analytics")
    assert combine([a, b]).purposes <= a.purposes
    assert combine([a, b]).purposes <= b.purposes


def test_load_labels_from_json(tmp_path):
    path = tmp_path / "labels.json"
    path.write_text(json.dumps({"messages": ["safety"]}))
    assert load_labels(path) == {"messages": Label.of("safety")}
