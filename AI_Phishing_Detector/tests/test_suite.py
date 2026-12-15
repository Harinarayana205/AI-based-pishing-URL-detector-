"""
Automated unit and strict data-integrity test suite for AI-Based Phishing URL Detection System.
Verifies feature extraction, URL validation, SQLite CRUD, analytics calculations,
and Strict Data Tests A through G using an isolated temporary SQLite database.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database import (
    delete_scan,
    get_analytics_data,
    get_dashboard_stats,
    get_scan_by_id,
    get_scan_history,
    init_db,
    insert_scan,
)
from feature_extraction import (
    FEATURE_NAMES,
    derive_risk_indicator,
    extract_url_features,
    validate_url,
)


def _perform_static_scan_to_db(raw_url: str, db_path: str) -> int:
    is_valid, err_msg, _ = validate_url(raw_url)
    if not is_valid:
        raise ValueError(err_msg)

    extracted = extract_url_features(raw_url)
    parsed = extracted["parsed_info"]
    risk_score, prediction = derive_risk_indicator(
        feature_values=extracted["feature_values"],
        model_probability=None,
    )
    return insert_scan(
        submitted_url=parsed["normalized_url"],
        domain=parsed["domain"],
        hostname=parsed["hostname"],
        prediction=prediction,
        risk_score=risk_score,
        model_probability=None,
        extracted_features=extracted["feature_details"],
        suspicious_indicators=extracted["suspicious_indicators"],
        model_name="Heuristic Structural Engine (Test)",
        db_path=db_path,
    )


class TestURLValidationAndFeatures(unittest.TestCase):
    def test_valid_url_input(self):
        ok, err, parsed = validate_url("https://example.com/docs/overview")
        self.assertTrue(ok)
        self.assertEqual(err, "")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["domain"], "example.com")
        self.assertEqual(parsed["protocol"], "HTTPS")

    def test_valid_public_and_schemeless_urls(self):
        urls = [
            ("https://www.linkedin.com", "linkedin.com"),
            ("https://www.google.com", "google.com"),
            ("https://www.india.gov.in", "india.gov.in"),
            ("https://www.ap.gov.in", "ap.gov.in"),
            ("https://www.github.com", "github.com"),
            ("https://www.irctc.co.in", "irctc.co.in"),
            ("https://www.example.com", "example.com"),
            ("example.com", "example.com"),
        ]
        for raw, expected_domain in urls:
            with self.subTest(url=raw):
                ok, err, parsed = validate_url(raw)
                self.assertTrue(ok, msg=err)
                self.assertIsNotNone(parsed)
                self.assertEqual(parsed["domain"], expected_domain)
                self.assertTrue(parsed["normalized_url"].startswith(("https://", "http://")))

    def test_empty_url_input(self):
        ok, err, parsed = validate_url("   ")
        self.assertFalse(ok)
        self.assertIsNone(parsed)
        self.assertTrue(len(err) > 0)

    def test_invalid_url_inputs(self):
        invalid_samples = [
            "not-a-valid-url",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "https://exa mple.com/test",
            "http://",
            "ftp://example.com/file",
        ]
        for bad_url in invalid_samples:
            with self.subTest(url=bad_url):
                ok, _, _ = validate_url(bad_url)
                self.assertFalse(ok)

    def test_feature_extraction_20_features(self):
        extracted = extract_url_features(
            "http://192.0.2.10:8080/login/verify-account/secure?id=12345"
        )
        self.assertEqual(len(extracted["feature_vector"]), 20)
        self.assertEqual(len(extracted["feature_details"]), 20)
        self.assertEqual(list(extracted["feature_values"].keys()), FEATURE_NAMES)
        self.assertEqual(extracted["feature_values"]["has_https"], 0)
        self.assertEqual(extracted["feature_values"]["uses_ip_address"], 1)
        self.assertEqual(extracted["feature_values"]["has_port_number"], 1)
        self.assertGreaterEqual(extracted["feature_values"]["suspicious_keyword_count"], 3)

        risk_score, prediction = derive_risk_indicator(extracted["feature_values"])
        self.assertGreaterEqual(risk_score, 50.0)
        self.assertEqual(prediction, "Potentially Phishing")


class TestStrictDatabaseAndAnalyticsFlow(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_phishing.db")
        init_db(db_path=self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_strict_data_tests_a_through_g(self):
        # Test A: Fresh database -> all counts must be zero
        stats = get_dashboard_stats(db_path=self.db_path)
        self.assertEqual(stats["total_scans"], 0)
        self.assertEqual(stats["phishing_count"], 0)
        self.assertEqual(stats["lower_risk_count"], 0)
        self.assertEqual(stats["today_scans"], 0)
        self.assertEqual(len(get_scan_history(db_path=self.db_path)), 0)

        # Test B: Submit one valid URL -> exactly one database record
        scan_id_1 = _perform_static_scan_to_db("https://example.com/", self.db_path)
        self.assertIsInstance(scan_id_1, int)
        stats_after_1 = get_dashboard_stats(db_path=self.db_path)
        self.assertEqual(stats_after_1["total_scans"], 1)

        # Test C: Re-query dashboard ("refresh") -> still exactly one record
        stats_refresh = get_dashboard_stats(db_path=self.db_path)
        self.assertEqual(stats_refresh["total_scans"], 1)
        fetched_1 = get_scan_by_id(scan_id_1, db_path=self.db_path)
        self.assertIsNotNone(fetched_1)
        self.assertEqual(fetched_1["submitted_url"], "https://example.com/")

        # Test D: Submit four additional URLs -> exactly five records
        scan_id_2 = _perform_static_scan_to_db("http://192.0.2.44/login/verify/banking", self.db_path)
        _perform_static_scan_to_db("https://docs.python.org/3/", self.db_path)
        _perform_static_scan_to_db("http://bit.ly/3xTestLink", self.db_path)
        _perform_static_scan_to_db("https://www.wikipedia.org/", self.db_path)
        self.assertEqual(get_dashboard_stats(db_path=self.db_path)["total_scans"], 5)

        # Test E: Delete one record -> exactly four records
        deleted = delete_scan(scan_id_2, db_path=self.db_path)
        self.assertTrue(deleted)
        self.assertIsNone(get_scan_by_id(scan_id_2, db_path=self.db_path))
        self.assertEqual(get_dashboard_stats(db_path=self.db_path)["total_scans"], 4)

        # Test F: Open analytics without submitting any new URL -> no new records created
        analytics = get_analytics_data(db_path=self.db_path)
        self.assertEqual(analytics["total_scans"], 4)
        self.assertEqual(len(get_scan_history(db_path=self.db_path)), 4)

        # Test G: Invalid URL input -> raises validation error and does NOT save to DB
        with self.assertRaises(ValueError):
            _perform_static_scan_to_db("javascript:alert(1)", self.db_path)
        self.assertEqual(get_dashboard_stats(db_path=self.db_path)["total_scans"], 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
