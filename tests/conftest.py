import pytest

from purposeflow import Engine, Label, Table


@pytest.fixture
def tables():
    """Three small fake source tables with different labels."""
    return {
        "profile": Table("profile", [{"user_id": "u1", "city": "Galway"}], Label.of("ads", "analytics", "safety")),
        "messages": Table("messages", [{"sender_id": "u1", "text": "hi"}], Label.of("safety")),
        "purchases": Table("purchases", [{"user_id": "u1", "amount": "10"}], Label.of("fraud", "billing")),
    }


@pytest.fixture
def engine(tables):
    """Trusted, in-process engine for testing the labelling logic.
    Isolation is tested separately in test_isolation.py."""
    return Engine(isolate=False, tables=tables)
