from __future__ import annotations

import json
from pathlib import Path

import pytest

from logtriage.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


@pytest.fixture
def log_file(tmp_path: Path, brute_force_lines: list[str]) -> Path:
    path = tmp_path / "auth.log"
    path.write_text("\n".join(brute_force_lines) + "\n", encoding="utf-8")
    return path


def test_text_report(log_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(log_file), "--reference", "2026-12-10T12:00:00+00:00"]) == EXIT_OK
    output = capsys.readouterr().out

    assert "Authentication triage" in output
    assert "Failed password" not in output
    assert "MEDIUM" in output
    assert "203.0.113.9" in output


def test_json_report(log_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(log_file), "--json", "--reference", "2026-12-10T12:00:00+00:00"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)

    assert payload["totals"]["failed"] == 6
    assert payload["totals"]["succeeded"] == 0
    assert payload["findings"][0]["rule"] == "brute_force"
    assert payload["stats"]["events"] == 6


def test_fail_on_any_exits_non_zero(log_file: Path) -> None:
    code = main([str(log_file), "--fail-on", "any", "--reference", "2026-12-10T12:00:00+00:00"])

    assert code == EXIT_FINDINGS


def test_clean_log_exits_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "clean.log"
    path.write_text(
        "Dec  8 14:00:00 web01 sshd[1]: Accepted publickey for alice from 192.0.2.50 port 22 ssh2\n",
        encoding="utf-8",
    )

    assert main([str(path), "--fail-on", "high", "--reference", "2026-12-10T12:00:00+00:00"]) == EXIT_OK
    assert "No findings" in capsys.readouterr().out


def test_missing_file_is_a_usage_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(tmp_path / "absent.log")]) == EXIT_USAGE
    assert "no such file" in capsys.readouterr().err


def test_log_without_events_is_a_usage_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "noise.log"
    path.write_text("nothing to see here\n", encoding="utf-8")

    assert main([str(path)]) == EXIT_USAGE
    assert "No authentication events" in capsys.readouterr().err


def test_bad_reference_is_rejected(log_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(log_file), "--reference", "yesterday"]) == EXIT_USAGE
    assert "not an ISO timestamp" in capsys.readouterr().err
