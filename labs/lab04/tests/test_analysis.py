from copy import deepcopy

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE_ID = "CVE-2099-10001"
VARIANT = 15


def analyze(payload):
    record = extract_record(payload, CVE_ID)
    return build_report(record, CVE_ID, VARIANT)


def get_metrics(payload):
    return payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"]


@pytest.mark.parametrize(
    ("score", "complexity", "expected"),
    [
        (7.9, "HIGH", "other"),
        (8.0, "HIGH", "review"),
        (8.1, "HIGH", "review"),
        (9.8, "LOW", "other"),
    ],
)
def test_threshold(sample_payload, score, complexity, expected):
    data = get_metrics(sample_payload)[0]["cvssData"]
    data["baseScore"] = score
    data["attackComplexity"] = complexity

    assert analyze(sample_payload)["decision"] == expected


def test_not_found():
    report = analyze({"vulnerabilities": []})
    assert report["decision"] == "not_found"
    assert report["score"] is None


def test_rejected(sample_payload):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["vulnStatus"] = "Rejected"
    cve["metrics"] = None

    report = analyze(sample_payload)
    assert report["decision"] == "rejected"
    assert report["score"] is None


def test_missing_status(sample_payload):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    del cve["vulnStatus"]

    assert analyze(sample_payload)["decision"] == "insufficient_data"


def test_missing_metrics(sample_payload):
    del sample_payload["vulnerabilities"][0]["cve"]["metrics"]

    assert analyze(sample_payload)["decision"] == "insufficient_data"


def test_missing_field(sample_payload):
    del get_metrics(sample_payload)[0]["cvssData"]["attackComplexity"]

    assert analyze(sample_payload)["decision"] == "insufficient_data"


@pytest.mark.parametrize("value", [None, 123, "INVALID", True])
def test_invalid_field(sample_payload, value):
    get_metrics(sample_payload)[0]["cvssData"]["attackComplexity"] = value

    with pytest.raises(ValueError, match="attackComplexity"):
        analyze(sample_payload)


@pytest.mark.parametrize(
    "score",
    [True, "8.0", -1, 11, None, float("nan"), float("inf")],
)
def test_invalid_score(sample_payload, score):
    get_metrics(sample_payload)[0]["cvssData"]["baseScore"] = score

    with pytest.raises(ValueError, match="baseScore"):
        analyze(sample_payload)


def test_primary_priority(sample_payload):
    metrics = get_metrics(sample_payload)
    secondary = deepcopy(metrics[0])
    secondary["type"] = "Secondary"
    secondary["cvssData"]["baseScore"] = 5.0
    metrics.insert(0, secondary)

    assert analyze(sample_payload)["score"] == 9.8


def test_first_without_primary(sample_payload):
    metrics = get_metrics(sample_payload)
    metrics[0]["type"] = "Secondary"

    second = deepcopy(metrics[0])
    second["cvssData"]["baseScore"] = 5.0
    metrics.append(second)

    assert analyze(sample_payload)["score"] == 9.8


def test_payload_unchanged(sample_payload):
    original = deepcopy(sample_payload)
    analyze(sample_payload)

    assert sample_payload == original


def test_wrong_cve(sample_payload):
    with pytest.raises(ValueError, match="CVE"):
        extract_record(sample_payload, "CVE-2099-10002")
