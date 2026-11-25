import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
CVE = "CVE-2099-10001"


def test_local_run_makes_report_without_network(capsys):
    code = main.main(["--cve", CVE, "--input", str(SAMPLE)])
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert code == 0
    assert captured.err == ""
    assert report["decision"] == "other"
    assert report["observed"] == "NONE"
    assert report["variant"] == 11


def test_missing_file(tmp_path, capsys):
    code = main.main(["--cve", CVE, "--input", str(tmp_path / "none.json")])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "файл" in captured.err


def test_invalid_json_file(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    code = main.main(["--cve", CVE, "--input", str(bad)])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "JSON" in captured.err


def test_invalid_structure(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text('{"vulnerabilities": 5}', encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(bad)]) == 1
    assert "Помилка перевірки даних" in capsys.readouterr().err


def test_response_for_other_cve_is_error(capsys):
    code = main.main(["--cve", "CVE-2099-99999", "--input", str(SAMPLE)])
    assert code == 1
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    "value", ["cve-2099-10001", "CVE-99-10001", "CVE-2099-123", "CVE-2099-10001x", ""]
)
def test_invalid_cve_exits_with_2(value):
    with pytest.raises(SystemExit) as info:
        main.main(["--cve", value, "--input", str(SAMPLE)])
    assert info.value.code == 2


def test_missing_cve_exits_with_2():
    with pytest.raises(SystemExit) as info:
        main.main([])
    assert info.value.code == 2


@pytest.mark.parametrize("bad_variant", [0, 16, True, "11", None, 11.0])
def test_invalid_variant_returns_2(monkeypatch, capsys, bad_variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", bad_variant)
    assert main.main(["--cve", CVE, "--input", str(SAMPLE)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "варіанта" in captured.err


@pytest.mark.parametrize(
    "error, text",
    [
        (requests.exceptions.ConnectTimeout("secret-detail"), "час очікування"),
        (requests.exceptions.ConnectionError("secret-detail"), "з'єднатися"),
        (requests.exceptions.JSONDecodeError("Invalid JSON", "{", 1), "JSON"),
        (api_client.UnexpectedStatusError(204), "204"),
    ],
)
def test_fetch_errors_give_code_1(monkeypatch, capsys, error, text):
    monkeypatch.setattr(main.api_client, "fetch_response", Mock(side_effect=error))
    code = main.main(["--cve", CVE])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert text in captured.err
    assert "secret-detail" not in captured.err


def test_http_error_shows_only_status(monkeypatch, capsys):
    response = Mock(spec=requests.Response)
    response.status_code = 404
    error = requests.exceptions.HTTPError("secret-body", response=response)
    monkeypatch.setattr(main.api_client, "fetch_response", Mock(side_effect=error))
    assert main.main(["--cve", CVE]) == 1
    err = capsys.readouterr().err
    assert "404" in err
    assert "secret-body" not in err


def test_network_mode_uses_fetch_response(monkeypatch, capsys):
    payload = json.loads(SAMPLE.read_text(encoding="utf-8"))
    fake_fetch = Mock(return_value=payload)
    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)
    assert main.main(["--cve", CVE]) == 0
    fake_fetch.assert_called_once_with(CVE)
    assert json.loads(capsys.readouterr().out)["decision"] == "other"


def test_input_mode_does_not_call_fetch(monkeypatch):
    fake_fetch = Mock()
    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)
    assert main.main(["--cve", CVE, "--input", str(SAMPLE)]) == 0
    fake_fetch.assert_not_called()
