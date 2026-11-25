from __future__ import annotations

import math
from typing import Any

# variant: (threshold, field, expected)
RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

ALLOWED_VALUES: dict[str, tuple[str, ...]] = {
    "attackVector": ("NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"),
    "attackComplexity": ("LOW", "HIGH"),
    "privilegesRequired": ("NONE", "LOW", "HIGH"),
    "userInteraction": ("NONE", "REQUIRED"),
    "scope": ("UNCHANGED", "CHANGED"),
    "confidentialityImpact": ("NONE", "LOW", "HIGH"),
    "integrityImpact": ("NONE", "LOW", "HIGH"),
    "availabilityImpact": ("NONE", "LOW", "HIGH"),
}


def _is_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _optional_text(container: dict[str, Any], key: str, label: str) -> str | None:
    if key not in container:
        return None
    value = container[key]
    if not _is_text(value):
        raise ValueError(f"{label} має бути непорожнім рядком")
    return value


def _english_description(cve: dict[str, Any]) -> str | None:
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("descriptions має бути списком")
    chosen = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("Елемент descriptions має бути об'єктом")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("lang і value в descriptions мають бути рядками")
        if chosen is None and lang == "en" and value.strip():
            chosen = value
    return chosen


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    if not isinstance(items, list):
        raise ValueError("cvssMetricV31 має бути списком")
    if not items:
        return None
    if not all(isinstance(item, dict) for item in items):
        raise ValueError("Елементи cvssMetricV31 мають бути об'єктами")
    return next((m for m in items if m.get("type") == "Primary"), items[0])


def _valid_score(value: object) -> bool:
    return (
        isinstance(value, int | float)
        and not isinstance(value, bool)
        and math.isfinite(value)
        and 0 <= value <= 10
    )


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    if not isinstance(payload, dict) or "vulnerabilities" not in payload:
        raise ValueError("Відповідь має бути об'єктом із полем vulnerabilities")
    items = payload["vulnerabilities"]
    if not isinstance(items, list) or len(items) > 1:
        raise ValueError("vulnerabilities має бути списком із 0 або 1 елемента")
    if not items:
        return None
    item = items[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("Елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("Ідентифікатор у відповіді не збігається із запитаним")

    record: dict[str, Any] = {
        "status": _optional_text(cve, "vulnStatus", "vulnStatus"),
        "description": _english_description(cve),
        "score": None,
        "source": None,
        "version": None,
        "vector": None,
        "cvss_data": None,
    }
    if record["status"] is None or record["status"] == "Rejected":
        return record

    metric = _select_metric(cve)
    if metric is None:
        return record
    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("cvssData має бути об'єктом")
    if not _valid_score(cvss_data.get("baseScore")):
        raise ValueError("baseScore має бути скінченним числом від 0 до 10")
    record["score"] = cvss_data["baseScore"]
    record["source"] = _optional_text(metric, "source", "source")
    record["vector"] = _optional_text(cvss_data, "vectorString", "vectorString")
    record["version"] = _optional_text(cvss_data, "version", "version")
    if record["version"] is not None and record["version"] != "3.1":
        raise ValueError('cvssData.version має дорівнювати "3.1"')
    record["cvss_data"] = dict(cvss_data)
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    if isinstance(variant, bool) or variant not in RULES:
        raise ValueError("Некоректний номер варіанта")
    threshold, field, expected = RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["status"]
    if record["status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    if record["status"] is None:
        report["decision"] = "insufficient_data"
        return report

    cvss_data = record["cvss_data"]
    if cvss_data is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = record["version"]
    report["score"] = record["score"]
    report["score_source"] = record["source"]
    report["vector"] = record["vector"]
    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss_data[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"Недопустиме значення поля {field}")
    report["observed"] = observed
    is_review = record["score"] >= threshold and observed == expected
    report["decision"] = "review" if is_review else "other"
    return report
