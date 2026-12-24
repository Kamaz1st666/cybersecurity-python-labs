import math
from typing import Any


class DataValidationError(ValueError):
    pass


RULES = {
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

ALLOWED_VALUES = {
    "attackVector": ("NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"),
    "attackComplexity": ("LOW", "HIGH"),
    "privilegesRequired": ("NONE", "LOW", "HIGH"),
    "userInteraction": ("NONE", "REQUIRED"),
    "scope": ("UNCHANGED", "CHANGED"),
    "confidentialityImpact": ("NONE", "LOW", "HIGH"),
    "integrityImpact": ("NONE", "LOW", "HIGH"),
    "availabilityImpact": ("NONE", "LOW", "HIGH"),
}


def optional_text(data: dict, field: str) -> str | None:
    """Перевірка необов'язкового текстового поля."""
    if field not in data:
        return None

    value = data[field]

    if not isinstance(value, str) or not value.strip():
        raise DataValidationError(f"Некоректне поле: {field}")

    return value


def extract_record(payload: object, cve_id: str) -> dict[str, Any] | None:
    """Повертає статус, опис і вибрану оцінку CVSS із відповіді."""
    if not isinstance(payload, dict):
        raise DataValidationError("Відповідь має бути словником")

    vulnerabilities = payload.get("vulnerabilities")

    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1:
        raise DataValidationError("Некоректний список vulnerabilities")

    if not vulnerabilities:
        return None

    item = vulnerabilities[0]

    if not isinstance(item, dict):
        raise DataValidationError("Некоректний запис")

    cve = item.get("cve")

    if not isinstance(cve, dict) or cve.get("id") != cve_id:
        raise DataValidationError("Некоректний ідентифікатор CVE")

    status = optional_text(cve, "vulnStatus")
    descriptions = cve.get("descriptions", [])
    description = None

    if not isinstance(descriptions, list):
        raise DataValidationError("Некоректний список descriptions")

    for entry in descriptions:
        if not isinstance(entry, dict):
            raise DataValidationError("Некоректний опис")

        lang = entry.get("lang")
        value = entry.get("value")

        if not isinstance(lang, str) or not isinstance(value, str):
            raise DataValidationError("Некоректні поля опису")

        if description is None and lang == "en" and value.strip():
            description = value

    record = {
        "description": description,
        "vuln_status": status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }

    if status is None or status == "Rejected":
        return record

    metrics = cve.get("metrics", {})

    if not isinstance(metrics, dict):
        raise DataValidationError("Некоректне поле metrics")

    scores = metrics.get("cvssMetricV31", [])

    if not isinstance(scores, list):
        raise DataValidationError("Некоректний список оцінок CVSS")

    if not scores:
        return record

    if not all(isinstance(score, dict) for score in scores):
        raise DataValidationError("Некоректний елемент оцінки")

    selected = next(
        (score for score in scores if score.get("type") == "Primary"),
        scores[0],
    )

    cvss_data = selected.get("cvssData")

    if not isinstance(cvss_data, dict):
        raise DataValidationError("Некоректне поле cvssData")

    score = cvss_data.get("baseScore")

    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not 0 <= score <= 10
        or not math.isfinite(score)
    ):
        raise DataValidationError("Некоректна оцінка baseScore")

    version = optional_text(cvss_data, "version")

    if version is not None and version != "3.1":
        raise DataValidationError("Очікується CVSS версії 3.1")

    record.update(
        {
            "cvss_version": version,
            "score": score,
            "score_source": optional_text(selected, "source"),
            "vector": optional_text(cvss_data, "vectorString"),
            "cvss_data": dict(cvss_data),
        }
    )

    return record


def build_report(
    record: dict[str, Any] | None,
    cve_id: str,
    variant: int,
) -> dict[str, Any]:
    """Формує JSON-звіт за правилом вибраного варіанта."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in RULES
    ):
        raise DataValidationError("Некоректний номер варіанта")

    threshold, field, expected = RULES[variant]

    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": threshold,
            "field": field,
            "expected": expected,
        },
        "observed": None,
        "decision": "not_found",
    }

    if record is None:
        return report

    for key in (
        "description",
        "vuln_status",
        "cvss_version",
        "score",
        "score_source",
        "vector",
    ):
        report[key] = record[key]

    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report

    report["decision"] = "insufficient_data"
    cvss_data = record["cvss_data"]

    if record["vuln_status"] is None or cvss_data is None:
        return report

    if field not in cvss_data:
        return report

    observed = cvss_data[field]

    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise DataValidationError(f"Некоректне значення {field}")

    report["observed"] = observed

    if record["score"] >= threshold and observed == expected:
        report["decision"] = "review"
    else:
        report["decision"] = "other"

    return report
