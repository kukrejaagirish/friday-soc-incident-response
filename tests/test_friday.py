import unittest
import json
import os
from friday.core.telemetry_ingestor import TelemetryIngestor
from friday.core.killchain_correlator import KillchainCorrelator
from friday.core.soar_playbook_engine import SOARPlaybookEngine
from friday.core.friday_scorecard import FridayScorecard

class TestFridaySOC(unittest.TestCase):
    def setUp(self):
        self.scenario_path = os.path.join(
            os.path.dirname(__file__), "..", "friday", "scenarios", "enterprise_soc_breach.json"
        )
        with open(self.scenario_path, "r", encoding="utf-8") as f:
            self.scenario_data = json.load(f)

    def test_01_telemetry_normalization(self):
        ingestor = TelemetryIngestor()
        normalized = ingestor.ingest_logs(self.scenario_data["raw_telemetry"])
        self.assertEqual(len(normalized), 5)
        self.assertEqual(normalized[0]["tactic"], "TA0001: Initial Access")
        self.assertEqual(normalized[0]["severity"], "CRITICAL")
        self.assertIn("attacker_ip", normalized[0])

    def test_02_cef_export(self):
        ingestor = TelemetryIngestor()
        normalized = ingestor.ingest_logs(self.scenario_data["raw_telemetry"])
        cef_events = ingestor.to_cef(normalized)
        self.assertEqual(len(cef_events), 5)
        self.assertTrue(cef_events[0].startswith("CEF:0|STARK_INDUSTRIES|FRIDAY_SOC|1.0|"))
        self.assertIn("src=198.51.100.42", cef_events[0])

    def test_03_killchain_correlation(self):
        ingestor = TelemetryIngestor()
        normalized = ingestor.ingest_logs(self.scenario_data["raw_telemetry"])
        correlator = KillchainCorrelator()
        campaign = correlator.correlate_events(normalized)
        self.assertIsNotNone(campaign)
        self.assertEqual(campaign["threat_actor"], "APT29_COZY_BEAR_EMULATION")
        self.assertEqual(len(campaign["stages"]), 5)
        self.assertGreaterEqual(campaign["composite_confidence"], 0.90)

    def test_04_soar_playbook_execution(self):
        ingestor = TelemetryIngestor()
        normalized = ingestor.ingest_logs(self.scenario_data["raw_telemetry"])
        correlator = KillchainCorrelator()
        campaign = correlator.correlate_events(normalized)
        soar = SOARPlaybookEngine()
        actions = soar.execute_containment(campaign)
        self.assertEqual(len(actions), 4)
        action_names = [a["action"] for a in actions]
        self.assertIn("NULL_ROUTE_BGP_BORDER", action_names)
        self.assertIn("EDR_ISOLATE_HOST", action_names)
        self.assertIn("OAUTH_REVOKE_SESSIONS", action_names)
        self.assertIn("VOLATILITY_RAM_DUMP", action_names)
        for act in actions:
            self.assertEqual(act["status"], "EXECUTED")

    def test_05_soc_scorecard_metrics(self):
        ingestor = TelemetryIngestor()
        normalized = ingestor.ingest_logs(self.scenario_data["raw_telemetry"])
        correlator = KillchainCorrelator()
        campaign = correlator.correlate_events(normalized)
        soar = SOARPlaybookEngine()
        actions = soar.execute_containment(campaign)
        scorecard = FridayScorecard()
        report = scorecard.generate_report(campaign, actions)
        self.assertLess(report["metrics"]["mttd_seconds"], 5.0)
        self.assertLess(report["metrics"]["mttc_seconds"], 2.0)
        self.assertEqual(report["metrics"]["autonomy_tier"], "Tier 4 Autonomous Copilot")
        self.assertTrue(report["compliance_alignment"]["cert_in_6hr_sla"]["status"])

if __name__ == "__main__":
    unittest.main()
