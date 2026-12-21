"""Unit and API tests for exposure density and category analytics."""

import io
import re
from app import create_app
from config import TestConfig
from scanner.exposure_analytics import (
    calculate_duplicate_recurrence,
    classify_workspace_alert_band,
    compute_category_breakdown,
    compute_row_exposure_density,
    rank_exposure_hotspots,
)


def test_category_breakdown_shares_sum_cleanly():
    rows = compute_category_breakdown({"email": 3, "phone": 1, "id": 0, "keyword": 0, "custom": 0})
    assert rows[0]["category"] == "email"
    assert rows[0]["share_pct"] == 75.0
    assert rows[1]["share_pct"] == 25.0


def test_row_exposure_density_and_alert_bands():
    assert compute_row_exposure_density(0, 10)["band"] == "None"
    assert compute_row_exposure_density(12, 10)["band"] == "Critical"
    assert classify_workspace_alert_band(60.0) == "Action-Required"
    assert classify_workspace_alert_band(20.0) == "Watch"
    assert classify_workspace_alert_band(5.0) == "Clear"
