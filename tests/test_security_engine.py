"""Unit tests for PII detection, risk scoring, and compliance controls."""

from security_engine import (
    assign_priority,
    calculate_risk_score,
    detect_pii_in_text,
    evaluate_control_status,
    is_valid_luhn,
    is_valid_pesel,
    mask_sample,
)


def test_pesel_checksum_validation() -> None:
    assert is_valid_pesel("85010112345") is True
    assert is_valid_pesel("90050567891") is True
    assert is_valid_pesel("90050567890") is False
    assert is_valid_pesel("12345") is False


def test_luhn_card_validation() -> None:
    assert is_valid_luhn("4532 1234 5678 9014") is True
    assert is_valid_luhn("4532 1234 5678 9010") is False


def test_phone_not_misclassified_as_pesel() -> None:
    assert detect_pii_in_text("+48123456789") == ["PHONE_PL"]
    assert detect_pii_in_text("501-234-567") == ["PHONE_PL"]
    assert detect_pii_in_text("85010112345") == ["PESEL"]
    assert detect_pii_in_text("jan.kowalski@example.com") == ["EMAIL"]
    assert detect_pii_in_text("4532 1234 5678 9014") == ["CREDIT_CARD"]
    assert detect_pii_in_text(None) == []


def test_mask_sample_truncates_to_50_chars() -> None:
    raw = "x" * 80
    assert len(mask_sample(raw)) == 50


def test_calculate_risk_score_formula_and_cap() -> None:
    assert calculate_risk_score(0, 0, 0) == 0
    assert calculate_risk_score(16, 4, 4) == 92
    assert calculate_risk_score(60, 4, 5) == 100


def test_assign_priority_thresholds() -> None:
    assert assign_priority(82) == "P1"
    assert assign_priority(70) == "P1"
    assert assign_priority(69) == "P2"
    assert assign_priority(40) == "P2"
    assert assign_priority(39) == "P3"


def test_evaluate_control_status() -> None:
    assert evaluate_control_status(4) == "PASS"
    assert evaluate_control_status(0) == "FAIL"
