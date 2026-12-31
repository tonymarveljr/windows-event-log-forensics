"""Validate the sanitized observations, not the unavailable raw EVTX evidence."""
import csv
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "sanitized"


def rows(name):
    with (DATA / f"{name}.csv").open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def total(name, column="count"):
    return sum(int(r[column]) for r in rows(name))


class CaseDataTests(unittest.TestCase):
    def test_six_sources_and_total(self):
        logs = rows("log_counts")
        self.assertEqual(len(logs), 6)
        self.assertEqual(total("log_counts", "event_count"), 27748)
        self.assertEqual(len({r["log"] for r in logs}), 6)

    def test_all_integrity_results(self):
        self.assertTrue(all(r["integrity_pre"] == r["integrity_post"] == "PASS"
                            for r in rows("log_counts")))

    def test_authentication_counts(self):
        counts = {int(r["event_id"]): int(r["count"]) for r in rows("authentication_summary")}
        self.assertEqual(counts[4624], 1270)
        self.assertEqual(counts[4625], total("failed_logon_patterns"))
        self.assertEqual(counts[4625], total("failed_logon_by_day"))
        self.assertEqual(counts[4672], 1205)

    def test_failed_logon_pseudonyms(self):
        patterns = {int(r["logon_type"]): int(r["count"]) for r in rows("failed_logon_patterns")}
        self.assertEqual(patterns, {2: 11, 5: 1})
        self.assertEqual({r["pseudonymous_account"] for r in rows("failed_logon_by_day")},
                         {"Account-01", "Account-02"})

    def test_shared_clock_delta(self):
        events = rows("clock_changes")
        self.assertEqual({float(r["corroborating_delta_seconds"]) for r in events}, {-7098.645})
        self.assertEqual(total("clock_changes", "record_count_total"), 35)
        self.assertEqual({r["log"] for r in events}, {"Security", "System"})

    def test_record_timestamp_discrepancy(self):
        events = rows("authentication_order_discrepancy")
        ids = [int(r["security_record_id"]) for r in events]
        offsets = [float(r["relative_time_seconds_from_first_record"]) for r in events]
        self.assertEqual(ids, sorted(ids))
        self.assertLess(offsets[1], offsets[0])
        self.assertLess(offsets[2], offsets[0])

    def test_defender_configuration_conservation(self):
        self.assertEqual(total("defender_configuration"), 513)
        self.assertEqual(total("defender_prioritized"), 24)
        counts = {r["category"]: int(r["count"]) for r in rows("defender_configuration")}
        self.assertEqual(counts["Exclusion configuration"], 10)

    def test_firewall_histogram(self):
        self.assertEqual(total("firewall_counts"), 836)
        self.assertEqual(len(rows("firewall_counts")), 6)

    def test_targeted_zero_signals(self):
        triage = {(r["log"], int(r["event_id"])): int(r["count"]) for r in rows("security_control_counts")}
        for event_id in (1116, 1117, 1118, 1119, 5001, 5013):
            self.assertEqual(triage["Defender", event_id], 0)
        self.assertEqual(triage["Security", 1102], 0)
        self.assertEqual(triage["System", 104], 0)
        self.assertEqual(triage["Defender", 5007], 513)
        self.assertEqual(triage["System", 7045], 25)

    def test_window_subset(self):
        window = rows("correlation_window_counts")
        self.assertEqual(total("correlation_window_counts"), 375)
        baseline = {r["log"]: int(r["event_count"]) for r in rows("log_counts")}
        self.assertTrue(all(0 <= int(r["count"]) <= baseline[r["log"]] for r in window))

    def test_milestone_order(self):
        times = [float(r["seconds_from_window_start"]) for r in rows("correlation_milestones")]
        self.assertEqual(times, sorted(times))
        self.assertTrue(all(0 <= t < 1800 for t in times))
        self.assertAlmostEqual(times[7] - times[6], 0.003, places=3)

    def test_selected_script_blocks(self):
        metrics = {r["metric"]: int(r["count"]) for r in rows("script_block_review")}
        self.assertEqual(metrics["event_records"], 77)
        self.assertEqual(metrics["unique_blocks"], metrics["complete_blocks"] + metrics["incomplete_blocks"])
        self.assertEqual(metrics["complete_blocks"], 24)
        self.assertEqual(metrics["parser_errors"], 0)
        self.assertEqual(metrics["selected_command_references"], 0)

    def test_software_installations(self):
        self.assertEqual(len(rows("service_installations")), 4)
        successes = [r for r in rows("installation_indicators") if r["event_id"] == "11707"]
        self.assertEqual(len(successes), 3)
        self.assertTrue(any("FTK" in r["indicators"] for r in successes))

    def test_exclusion_corroboration(self):
        exclusions = rows("exclusion_corroboration")
        self.assertEqual(len(exclusions), 10)
        self.assertEqual([int(r["defender_record_id"]) for r in exclusions], list(range(579, 589)))
        self.assertEqual(sum(r["scope"] == "Processes" for r in exclusions), 9)
        self.assertTrue(all("AccessData" in r["product_indicators"] and "FTK" in r["product_indicators"] for r in exclusions))

    def test_public_csv_privacy_fields(self):
        forbidden_columns = {"username", "targetusername", "ipaddress", "originalpath", "workingpath",
                             "scriptblocktext", "imagepath", "rawmessage"}
        for path in DATA.glob("*.csv"):
            with path.open(encoding="utf-8", newline="") as source:
                reader = csv.DictReader(source)
                self.assertFalse(forbidden_columns.intersection(h.casefold() for h in reader.fieldnames), path.name)
                for row in reader:
                    self.assertTrue(None not in row and None not in row.values(), path.name)

    def test_no_raw_evidence_files(self):
        forbidden = {".evtx", ".pcap", ".pcapng", ".dmp", ".raw", ".e01", ".msi", ".exe", ".sys", ".dll"}
        self.assertFalse([p for p in ROOT.rglob("*") if p.is_file() and p.suffix.casefold() in forbidden])


if __name__ == "__main__":
    unittest.main()
