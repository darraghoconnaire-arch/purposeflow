import json
from pathlib import Path

import pytest

from purposeflow import UnlabelledTableError, load_dataset
from purposeflow.cli import main

DEMO = Path(__file__).parent.parent / "examples" / "messaging_demo"


def test_demo_blocks_both_leaks_and_exits_nonzero(capsys):
    code = main(["run", str(DEMO)])
    out = capsys.readouterr().out
    assert code == 1
    assert "BLOCKED   build_ad_interests" in out
    assert "BLOCKED   ads_from_stats" in out
    assert "4 allowed, 2 violation(s)" in out


def test_log_mode_reports_but_does_not_block(capsys):
    main(["run", str(DEMO), "--mode", "log"])
    out = capsys.readouterr().out
    assert "BLOCKED" not in out
    assert out.count("VIOLATION") == 2


def test_explain_shows_lineage(capsys):
    assert main(["explain", str(DEMO), "spam_flags"]) == 0
    out = capsys.readouterr().out
    assert "spam_flags" in out and "messages" in out


def test_explain_says_when_table_was_blocked(capsys):
    assert main(["explain", str(DEMO), "ad_interests"]) == 1
    assert "was blocked" in capsys.readouterr().out


def test_unlabelled_csv_fails_closed(tmp_path):
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "secret.csv").write_text("a,b\n1,2\n")
    (tmp_path / "labels.json").write_text(json.dumps({}))
    with pytest.raises(UnlabelledTableError, match="secret"):
        load_dataset(tmp_path)


def test_cli_reports_unlabelled_table_as_error(tmp_path, capsys):
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "secret.csv").write_text("a,b\n1,2\n")
    (tmp_path / "labels.json").write_text("{}")
    (tmp_path / "pipeline.py").write_text("PIPELINE = []\n")
    assert main(["run", str(tmp_path)]) == 2
    assert "secret" in capsys.readouterr().err
