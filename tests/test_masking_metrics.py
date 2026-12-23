"""Unit and API tests for column risk and masking completeness analytics."""

import io
import re
from app import create_app
from config import TestConfig
from scanner.masking_metrics import (
    build_remediation_queue,
    compute_masking_completeness,
    evaluate_mask_strength_grade,
    format_column_risk_badge,
    summarize_workspace_masking_posture,
)


def test_masking_completeness_and_grade_scoring():
    empty = compute_masking_completeness([])
    assert empty["completeness_pct"] == 100.0
    partial = compute_masking_completeness(
        [{"masked_value": "r***@b.com", "value_hash": "abc123"}, {"masked_value": "", "value_hash": ""}]
    )
    assert partial["completeness_pct"] == 50.0
    assert evaluate_mask_strength_grade(100.0, 100.0) == "A"
    assert evaluate_mask_strength_grade(60.0, 70.0) == "C"
