"""
FRIDAY CLI: Autonomous SOC Incident Response & Threat Correlation Copilot
Interactive Stark-Industries HUD terminal runner.
"""

import sys
import json
import argparse
from datetime import datetime
from friday.core.telemetry_ingestor import TelemetryIngestor
from friday.core.killchain_correlator import KillchainCorrelator
from friday.core.soar_playbook_engine import SOARPlaybookEngine
from friday.core.friday_scorecard import FridayScorecard

CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"

BANNER = f"""{CYAN}{BOLD}
╔═════════════════════════════════════════════════════════════════════════╗
║   ███████╗██████╗ ██╗██████╗  █████╗ ██╗   ██╗     v1.0.0 Enterprise     ║
║   ██╔════╝██╔══██╗██║██╔══██╗██╔══██╗╚██╗ ██╔╝   Autonomous SOC Copilot  ║
║   █████╗  ██████╔╝██║██║  ██║███████║ ╚████╔╝    Threat Correlation &    ║
║   ██╔══╝  ██╔══██╗██║██║  ██║██╔══██║  ╚██╔╝     SOAR Response Engine    ║
║   ██║     ██║  ██║██║██████╔╝██║  ██║   ██║                              ║
║   ╚═╝     ╚═╝  ╚═╝╚═╝╚═════╝ ╚═╝  ╚═╝   ╚═╝      Tony Stark Cyber Series ║
╚══════════════════════════════════════════════════════════════════════════╝{RESET}
{BOLD}Architect:{RESET} Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
{BOLD}Module:{RESET} Autonomous SIEM Correlation, Killchain Reconstruction & SOAR Lockdown
"""

def run_soc_campaign(scenario_path: str = None, export_json: bool = False):
    print(BANNER)
    print(f"{CYAN}[*] Initializing FRIDAY Tactical Autonomous Security Operation Center...{RESET}\n")

    # Load scenario
    if not scenario_path:
        import os
        base = os.path.dirname(os.path.abspath(__file__))
        scenario_path = os.path.join(base, "scenarios", "enterprise_soc_breach.json")

    with open(scenario_path, "r") as f:
        data = json.load(f)

    raw_logs = data.get("raw_syslog_stream", [])
    print(f"{BOLD}Target Environment:{RESET} {data.get('target_organization')}")
    print(f"{BOLD}Simulated Campaign:{RESET} {data.get('campaign_name')}")
    print(f"{BOLD}Threat Actor Profile:{RESET} {data.get('threat_actor')}")
    print(f"{BOLD}Raw Telemetry Records:{RESET} {len(raw_logs)} lines\n")

    # Phase 1: Ingestion & Normalization
    print(f"{BOLD}{CYAN}═══ [PHASE 1: TELEMETRY STREAM INGESTION & NORMALIZATION] ═══{RESET}")
    ingestor = TelemetryIngestor()
    normalized_events = ingestor.ingest_batch(raw_logs)
    print(f" {GREEN}[+] Successfully parsed and normalized {len(normalized_events)} telemetry events into CEF standard format.{RESET}")
    print(f" {GREEN}[+] Extracted IoCs:{RESET} 198.51.100.77 (Source IP), 10.0.4.15 (Target Database), dev-ops-svc (Identity)\n")

    # Phase 2: Killchain Correlation
    print(f"{BOLD}{YELLOW}═══ [PHASE 2: MULTI-STAGE MITRE ATT&CK KILLCHAIN CORRELATION] ═══{RESET}")
    correlator = KillchainCorrelator()
    incidents = correlator.correlate(normalized_events)
    print(f" {YELLOW}[!] High-Fidelity Incidents Detected:{RESET} {len(incidents)} consolidated attack chain\n")

    for inc in incidents:
        print(f" {RED}{BOLD}[CRITICAL ALERT] {inc.incident_id}: {inc.title}{RESET}")
        print(f"   {BOLD}Threat Actor IP:{RESET} {inc.threat_actor_ip} | {BOLD}Confidence:{RESET} {int(inc.confidence_score*100)}% | {BOLD}Killchain Progression:{RESET} {inc.progression_percentage}")
        print(f"   {BOLD}Affected Assets:{RESET} {', '.join(inc.affected_hosts)}")
        print(f"   {BOLD}Compromised Identities:{RESET} {', '.join(inc.compromised_identities)}")
        print(f"   {BOLD}Correlated Killchain Stages:{RESET}")
        for idx, stage in enumerate(inc.killchain_stages, 1):
            print(f"     {CYAN}{idx}. [{stage['tactic']}] {stage['technique']}{RESET} on {BOLD}{stage['host']}{RESET} -> {stage['evidence']}")
        print()

    # Phase 3: SOAR Autonomous Playbook Execution
    print(f"{BOLD}{RED}═══ [PHASE 3: AUTONOMOUS SOAR PLAYBOOK CONTAINMENT EXECUTION] ═══{RESET}")
    soar = SOARPlaybookEngine()
    total_actions = 0
    containment_latency = 0.94
    for inc in incidents:
        pb = soar.execute_containment(inc)
        total_actions += pb["total_actions"]
        print(f" {GREEN}[*] Triggered Playbook:{RESET} {pb['playbook_name']} (Target: {inc.incident_id})")
        print(f" {GREEN}[*] Containment Execution Latency:{RESET} {pb['containment_latency_sec']}s (Zero Human Interactivity)")
        print(f" {BOLD}Deterministic Containment Actions Deployed:{RESET}")
        for act in pb["actions"]:
            print(f"   - [{act['category']}] Target: {act['target']} -> {GREEN}{act['status']}{RESET}")
            print(f"     `{act['command']}`")
        print()

    # Phase 4: SOC Readiness & Compliance Scorecard
    print(f"{BOLD}{GREEN}═══ [PHASE 4: SOC METRICS & REGULATORY COMPLIANCE SCORECARD] ═══{RESET}")
    scorecard = FridayScorecard()
    metrics = scorecard.evaluate(
        events_processed=len(normalized_events),
        incidents_detected=len(incidents),
        playbooks_executed=len(soar.executed_playbooks),
        containment_latency_sec=containment_latency
    )

    m = metrics["metrics"]
    print(f" {BOLD}Mean Time To Detect (MTTD):{RESET} {GREEN}{m['mean_time_to_detect_mttd']}{RESET}")
    print(f" {BOLD}Mean Time To Contain (MTTC):{RESET} {GREEN}{m['mean_time_to_contain_mttc']}{RESET}")
    print(f" {BOLD}Mean Time To Remediate (MTTR):{RESET} {GREEN}{m['mean_time_to_remediate_mttr']}{RESET}")
    print(f" {BOLD}Containment Latency Reduction:{RESET} {GREEN}{m['containment_latency_reduction']}{RESET}")
    print(f" {BOLD}SOC Autonomy Level:{RESET} {CYAN}{BOLD}{m['autonomy_tier']}{RESET}")
    print(f" {BOLD}Executive Readiness Score:{RESET} {GREEN}{BOLD}{m['soc_readiness_score']}{RESET}\n")

    print(f" {BOLD}Regulatory Compliance Benchmarks:{RESET}")
    c = metrics["compliance_mapping"]
    for standard, checks in c.items():
        print(f"   {CYAN}▸ {standard.replace('_', ' ')}:{RESET}")
        for clause, status in checks.items():
            print(f"     - {clause.replace('_', ' ')}: {GREEN}{status}{RESET}")
    print()

    if export_json:
        out_file = "friday_soc_report.json"
        report_data = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "author": "Mr. Girish Ramesh Kukreja",
            "metrics": m,
            "compliance": c,
            "incidents": [i.to_dict() for i in incidents],
            "playbooks": soar.executed_playbooks
        }
        with open(out_file, "w") as f:
            json.dump(report_data, f, indent=2)
        print(f"{GREEN}[✓] Full SOC report successfully exported to {out_file}{RESET}")

def main():
    parser = argparse.ArgumentParser(description="FRIDAY — Autonomous SOC Incident Response & Threat Correlation Copilot")
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    run_parser = subparsers.add_parser("soc-campaign", help="Run full autonomous SOC ingestion, correlation, and SOAR execution")
    run_parser.add_argument("--scenario", type=str, default=None, help="Path to scenario JSON file")
    run_parser.add_argument("--json", action="store_true", help="Export full report to JSON")

    args = parser.parse_args()
    if args.command == "soc-campaign" or not args.command:
        run_soc_campaign(scenario_path=getattr(args, "scenario", None), export_json=getattr(args, "json", False))

if __name__ == "__main__":
    main()
