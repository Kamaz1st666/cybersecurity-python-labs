import json
from unittest.mock import Mock

import pytest

from labs.lab04 import api_client, main

CVE_ID = "CVE-2099-10001"


def test_local_mode(tmp_path, capsys, monkeypatch, sample_payload):
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(sample_payload), encoding="utf-8")

    fetch = Mock(side_effect=AssertionError("Unexpected network request"))
    monkeypatch.setattr(api_client, "fetch_response", fetch)

    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0

    captured = capsys.readouterr()
    report = json.loads(captured.out)

    assert report["variant"] == 15
    assert report["score"] == 9.8
    assert report["observed"] == "LOW"
    assert report["decision"] == "other"
    assert captured.err == ""

    fetch.assert_not_called()


def test_invalid_json(tmp_path, capsys):
    path = tmp_path / "invalid.json"
    path.write_text("{invalid", encoding="utf-8")

    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "JSON" in captured.err


def test_missing_file(tmp_path, capsys):
    path = tmp_path / "missing.json"

    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--cve", "INVALID"],
        ["--cve", "cve-2099-10001"],
    ],
)
def test_invalid_arguments(argv):
    with pytest.raises(SystemExit) as exc:
        main.main(argv)

    assert exc.value.code == 2


@pytest.mark.parametrize("variant", [0, 16, True, "15"])
def test_invalid_variant(monkeypatch, capsys, variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)

    assert main.main(["--cve", CVE_ID]) == 2
    assert capsys.readouterr().err


def test_api_mode(monkeypatch, capsys, sample_payload):
    fetch = Mock(return_value=sample_payload)
    monkeypatch.setattr(api_client, "fetch_response", fetch)

    assert main.main(["--cve", CVE_ID]) == 0

    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "other"

    fetch.assert_called_once_with(CVE_ID)


def test_api_error(monkeypatch, capsys):
    fetch = Mock(side_effect=api_client.ApiClientError("HTTP error: 429"))
    monkeypatch.setattr(api_client, "fetch_response", fetch)

    assert main.main(["--cve", CVE_ID]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "429" in captured.err


def test_invalid_data(tmp_path, capsys):
    path = tmp_path / "data.json"
    path.write_text("{}", encoding="utf-8")

    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    assert capsys.readouterr().err


def test_not_found(monkeypatch, capsys):
    fetch = Mock(return_value={"vulnerabilities": []})
    monkeypatch.setattr(api_client, "fetch_response", fetch)

    assert main.main(["--cve", CVE_ID]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"
