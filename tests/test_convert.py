"""Tests for the offline CSV -> JSON Lines bootstrap converter (iot_ids.convert)."""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from iot_ids import adapters, convert, schema, synthetic  # noqa: E402


def _run(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["convert", *args])
    convert.main()


def _read(path):
    with open(path) as fh:
        return [json.loads(line) for line in fh]


def test_convert_writes_only_bootstrap_rows(tmp_path, monkeypatch):
    csv_path = synthetic.generate(str(tmp_path / "s.csv"), rows=1000, seed=3)
    out = tmp_path / "nested" / "dir" / "boot.jsonl"  # parent dirs are created
    _run(monkeypatch, "--file", csv_path, "--out", str(out))

    expected = [ev for i, _, ev in adapters.iter_events(csv_path) if adapters.is_bootstrap_row(i)]
    written = _read(out)
    assert written == expected
    assert 250 <= len(written) <= 350


def test_convert_output_is_canonical(tmp_path, monkeypatch):
    csv_path = synthetic.generate(str(tmp_path / "s.csv"), rows=300, seed=4)
    out = tmp_path / "boot.jsonl"
    _run(monkeypatch, "--file", csv_path, "--out", str(out))
    for ev in _read(out):
        assert ev["true_class"] in schema.CLASSES
        assert "raw" not in ev and "event_id" not in ev  # added later by the producer
        for f in schema.STRING_FIELDS + schema.INT_FIELDS + schema.FLOAT_FIELDS:
            assert f in ev


def test_convert_respects_limit(tmp_path, monkeypatch, capsys):
    csv_path = synthetic.generate(str(tmp_path / "s.csv"), rows=1000, seed=5)
    out = tmp_path / "boot.jsonl"
    _run(monkeypatch, "--file", csv_path, "--out", str(out), "--limit", "25")
    assert len(_read(out)) == 25
    assert "25 events" in capsys.readouterr().out
