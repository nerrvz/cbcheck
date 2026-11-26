import copy

import pytest

from labs.lab04 import analysis

CVE = "CVE-2099-10001"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def metric(score=9.8, ui="NONE", type_="Primary", source="nvd@nist.gov"):
    return {
        "source": source,
        "type": type_,
        "cvssData": {
            "version": "3.1",
            "vectorString": VECTOR,
            "userInteraction": ui,
            "baseScore": score,
        },
    }


def payload(metrics=None, status="Analyzed", cve_id=CVE):
    cve = {"id": cve_id, "descriptions": [{"lang": "en", "value": "Test"}]}
    if status is not None:
        cve["vulnStatus"] = status
    if metrics is not None:
        cve["metrics"] = {"cvssMetricV31": metrics}
    return {"vulnerabilities": [{"cve": cve}]}


def report_for(data, variant=11):
    return analysis.build_report(analysis.extract_record(data, CVE), CVE, variant)


@pytest.mark.parametrize(
    "score, ui, expected",
    [
        (5.9, "REQUIRED", "other"),
        (6.0, "REQUIRED", "review"),
        (6.1, "REQUIRED", "review"),
        (9.8, "NONE", "other"),
    ],
)
def test_rule_variant_11(score, ui, expected):
    assert report_for(payload([metric(score, ui)]))["decision"] == expected


def test_report_has_rule_and_observed():
    report = report_for(payload([metric(7.5, "REQUIRED")]))
    assert report["rule"] == {
        "threshold": 6.0,
        "field": "userInteraction",
        "expected": "REQUIRED",
    }
    assert report["observed"] == "REQUIRED"
    assert report["score"] == 7.5
    assert report["score_source"] == "nvd@nist.gov"
    assert report["vector"] == VECTOR
    assert report["cvss_version"] == "3.1"


def test_not_found():
    report = report_for({"vulnerabilities": []})
    assert report["decision"] == "not_found"
    assert report["cve_id"] == CVE
    assert report["variant"] == 11
    assert report["rule"]["field"] == "userInteraction"
    for key in ("description", "vuln_status", "cvss_version", "score",
                "score_source", "vector", "observed"):
        assert report[key] is None


def test_rejected_ignores_high_score():
    report = report_for(payload([metric(9.8, "REQUIRED")], status="Rejected"))
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Test"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status_is_insufficient_data():
    report = report_for(payload([metric(9.8, "REQUIRED")], status=None))
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None


@pytest.mark.parametrize("metrics", [None, []])
def test_missing_score_is_insufficient_data(metrics):
    assert report_for(payload(metrics))["decision"] == "insufficient_data"


def test_missing_field_is_insufficient_data():
    item = metric(9.0, "REQUIRED")
    del item["cvssData"]["userInteraction"]
    report = report_for(payload([item]))
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.0
    assert report["observed"] is None


@pytest.mark.parametrize("bad_value", [None, "MAYBE", 5, ["REQUIRED"]])
def test_invalid_field_raises(bad_value):
    with pytest.raises(ValueError):
        report_for(payload([metric(9.0, bad_value)]))


@pytest.mark.parametrize("bad_score", ["9.8", True, -0.1, 10.1, float("nan"),
                                       float("inf"), None])
def test_invalid_score_raises(bad_score):
    with pytest.raises(ValueError):
        report_for(payload([metric(bad_score, "REQUIRED")]))


def test_primary_has_priority_over_earlier_secondary():
    metrics = [metric(3.0, "NONE", "Secondary", "other"), metric(7.0, "REQUIRED")]
    report = report_for(payload(metrics))
    assert report["score"] == 7.0
    assert report["decision"] == "review"


def test_first_metric_used_without_primary():
    metrics = [
        metric(6.5, "REQUIRED", "Secondary", "a@x.org"),
        metric(9.0, "NONE", "Secondary", "b@x.org"),
    ]
    report = report_for(payload(metrics))
    assert report["score"] == 6.5
    assert report["score_source"] == "a@x.org"


@pytest.mark.parametrize(
    "bad_payload",
    [
        [],
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": [{"cve": {"id": CVE}}, {"cve": {"id": CVE}}]},
        {"vulnerabilities": [{}]},
        payload([metric()], cve_id="CVE-2099-99999"),
    ],
)
def test_invalid_payload_raises(bad_payload):
    with pytest.raises(ValueError):
        analysis.extract_record(bad_payload, CVE)


def test_wrong_metrics_types_raise():
    data = payload([metric()])
    data["vulnerabilities"][0]["cve"]["metrics"] = None
    with pytest.raises(ValueError):
        analysis.extract_record(data, CVE)


@pytest.mark.parametrize("variant", [1, 10, 12, 0, True])
def test_other_variants_are_not_implemented(variant):
    with pytest.raises(ValueError):
        analysis.build_report(None, CVE, variant)


def test_payload_is_not_modified():
    data = payload([metric(7.0, "REQUIRED")])
    snapshot = copy.deepcopy(data)
    report_for(data)
    assert data == snapshot
