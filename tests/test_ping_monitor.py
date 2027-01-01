import csv
import json
import os
import re
import sys
import tempfile
import unittest
from collections import deque
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from openpyxl import load_workbook

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR))

from PySide6.QtCore import QEventLoop, QTimer, Qt
from PySide6.QtWidgets import QApplication, QTableWidgetItem

import ping_monitor
from probes import ProbeResult


class PingMonitorAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.application = QApplication.instance() or QApplication([])
        ping_monitor._ensure_system_fonts()

    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.original_config_path = ping_monitor.PingMonitorApp.CONFIG_FILE
        ping_monitor.PingMonitorApp.CONFIG_FILE = Path(self.temporary_directory.name) / "config.json"
        self.window = ping_monitor.PingMonitorApp()
        self.window._msg = lambda *args: None
        self.window._confirm = lambda *args: False

    def tearDown(self):
        self.window.close()
        self.application.processEvents()
        ping_monitor.PingMonitorApp.CONFIG_FILE = self.original_config_path
        self.temporary_directory.cleanup()

    def test_theme_is_saved_and_restored(self):
        self.assertEqual(self.window.theme_btn.text(), "☾")
        self.window.toggle_theme()
        self.assertEqual(self.window.theme_btn.text(), "☀")
        self.window.save_config()

        saved_config = json.loads(Path(self.window.CONFIG_FILE).read_text(encoding="utf-8"))
        self.assertIs(saved_config["dark_theme"], False)

        restored_window = ping_monitor.PingMonitorApp()
        self.assertFalse(restored_window._is_dark)
        self.assertEqual(restored_window.theme_btn.text(), "☀")
        restored_window.close()

    def test_invalid_config_is_reported(self):
        Path(self.window.CONFIG_FILE).write_text('{"interval": "fast"}', encoding="utf-8")

        self.window.load_config()

        self.assertIn("interval", self.window.config_warning)

    def test_invalid_config_is_rejected_without_partially_applying_values(self):
        self.window.host_entry.setText("keep.example")
        Path(self.window.CONFIG_FILE).write_text(
            '{"hosts": "replace.example", "packet_size": 1200, "interval": 99999}',
            encoding="utf-8",
        )

        self.window.load_config()

        self.assertIn("interval", self.window.config_warning)
        self.assertEqual(self.window.host_entry.text(), "keep.example")
        self.assertEqual(self.window.packet_spin.value(), 56)

    def test_stop_keeps_controls_disabled_until_worker_finishes(self):
        class PendingTask:
            def __init__(self):
                self.stop_requested = False

            def request_stop(self):
                self.stop_requested = True

        run_id = 17
        task = PendingTask()
        self.window._run_id = run_id
        self.window.is_monitoring = True
        self.window.probe_task = task

        self.window.stop_monitoring()

        self.assertTrue(task.stop_requested)
        self.assertFalse(self.window.host_entry.isEnabled())
        self.assertEqual(self.window.status_pill.text(), "STOPPING")

        self.window._handle_probe_task_finished(run_id)

        self.assertTrue(self.window.host_entry.isEnabled())
        self.assertEqual(self.window.status_pill.text(), "IDLE")

    def test_import_hosts_reads_all_targets_from_one_comma_separated_line(self):
        host_file = Path(self.temporary_directory.name) / "hosts.txt"
        host_file.write_text(
            "one.example, two.example; Router (192.0.2.10), 192.0.2.11\n",
            encoding="utf-8",
        )
        self.window.host_entry.clear()
        self.window._open_file_dialog = lambda *args, **kwargs: str(host_file)

        self.window.import_hosts_from_file()

        self.assertEqual(
            self.window.host_entry.text(),
            "one.example, two.example, 192.0.2.10, 192.0.2.11",
        )

    def test_supplied_500_host_list_imports_without_changing_targets(self):
        host_file = PROJECT_DIR / "ping_domains.txt"
        self.window.host_entry.clear()
        self.window._open_file_dialog = lambda *args, **kwargs: str(host_file)

        self.window.import_hosts_from_file()

        imported = self.window.host_entry.text().split(", ")
        self.assertEqual(len(imported), 500)
        self.assertEqual(imported[0], "google.com")
        self.assertIn("hotels.com", imported)

    def test_result_updates_are_main_thread_owned_and_history_is_bounded(self):
        target = "localhost"
        self.window._run_id = 4
        self.window.is_monitoring = True
        self.window.graph_history_points = 2
        self.window.host_data[target] = {
            "latencies": deque(maxlen=2),
            "latency_count": 0,
            "latency_sum": 0.0,
            "min_latency": None,
            "max_latency": None,
            "sent": 0,
            "received": 0,
            "timeline_stats": [],
            "log_rows": [],
            "last_status": None,
            "last_error": None,
            "consecutive_fails": 0,
            "last_down_time": "-",
        }
        self.window.table.setRowCount(1)
        host_item = QTableWidgetItem(target)
        self.window.table.setItem(0, 0, host_item)
        self.window._host_items[target] = host_item

        for latency in (10.0, 20.0, 30.0):
            self.window._handle_probe_result(4, target, ProbeResult("Connected", latency))

        data = self.window.host_data[target]
        self.assertEqual(list(data["latencies"]), [20.0, 30.0])
        self.assertEqual(ping_monitor.PingMonitorApp._compute_host_stats(data)[3:], (10.0, 30.0, 20.0))

        self.window._handle_probe_result(3, target, ProbeResult("Connected", 40.0))
        self.assertEqual(data["sent"], 3)

    @patch("probes.async_ping", new_callable=AsyncMock)
    def test_thread_pool_probe_updates_the_window(self, ping_mock):
        ping_mock.return_value = SimpleNamespace(is_alive=True, avg_rtt=0.5)
        self.window.host_entry.setText("127.0.0.1")
        self.window.timeout_spin.setValue(0.5)
        self.window.ping_interval_seconds = 1.0
        self.window.toggle_monitoring()

        event_loop = QEventLoop()
        QTimer.singleShot(500, event_loop.quit)
        event_loop.exec()
        self.window.stop_monitoring()

        data = self.window.host_data["127.0.0.1"]
        self.assertEqual(data["sent"], 1)
        self.assertEqual(data["received"], 1)
        self.assertEqual(self.window.table.item(0, 1).text(), "Connected")
        ping_mock.assert_awaited_once()

    def test_csv_export_includes_summary_down_and_probe_rows(self):
        target = "invalid.example"
        self.window.host_data[target] = {
            "sent": 1,
            "received": 0,
            "latencies": deque(maxlen=60),
            "latency_count": 0,
            "latency_sum": 0.0,
            "min_latency": None,
            "max_latency": None,
            "last_status": "No ICMP Reply",
            "last_error": "name lookup failed",
            "consecutive_fails": 1,
            "last_down_time": "2026-10-03 12:00:00",
            "log_rows": [(1, "2026-10-03 12:00:00", "No ICMP Reply", "")],
        }
        report_path = Path(self.temporary_directory.name) / "report.csv"
        self.window._open_file_dialog = lambda *args, **kwargs: str(report_path)

        self.window.export_report_csv()

        with report_path.open(encoding="utf-8-sig", newline="") as report_file:
            rows = list(csv.DictReader(report_file))
        sections = [row["Section"] for row in rows if row["Section"]]
        self.assertEqual(sections, ["Summary", "No ICMP Reply", "Probe"])
        no_reply_row = next(row for row in rows if row["Section"] == "No ICMP Reply")
        self.assertEqual(no_reply_row["Status"], "No ICMP Reply")

    def test_csv_export_includes_recovered_hosts_with_lost_pings(self):
        target = "recovered.example"
        self.window.host_data[target] = {
            "sent": 3, "received": 2, "checks": 3,
            "latencies": deque([10.0, None, 12.0], maxlen=60), "latency_count": 2,
            "latency_sum": 22.0, "min_latency": 10.0, "max_latency": 12.0,
            "last_status": "Connected", "last_error": None,
            "consecutive_fails": 0, "last_down_time": "2026-10-03 12:00:01",
            "timeline_stats": [
                "[2026-10-03 12:00:00] Seq 1: Success — Latency 10.00 ms",
                "[2026-10-03 12:00:01] Seq 2: FAILED — No ICMP Reply",
                "[2026-10-03 12:00:02] Seq 3: Success — Latency 12.00 ms",
            ],
            "log_rows": [
                (1, "2026-10-03 12:00:00", "Success", 10.0),
                (2, "2026-10-03 12:00:01", "No ICMP Reply", ""),
                (3, "2026-10-03 12:00:02", "Success", 12.0),
            ],
        }
        report_path = Path(self.temporary_directory.name) / "report_recovered.csv"
        self.window._open_file_dialog = lambda *args, **kwargs: str(report_path)

        self.window.export_report_csv()

        with report_path.open(encoding="utf-8-sig", newline="") as report_file:
            rows = list(csv.DictReader(report_file))

        # 1. Recovered host with lost pings must appear in No ICMP Reply section
        no_reply_rows = [r for r in rows if r["Section"] == "No ICMP Reply"]
        self.assertEqual(len(no_reply_rows), 1)
        self.assertEqual(no_reply_rows[0]["Host"], target)
        self.assertIn("Recovered", no_reply_rows[0]["Status"])
        self.assertEqual(no_reply_rows[0]["Last_Down_At"], "2026-10-03 12:00:01")

        # 2. Probe section must contain the No ICMP Reply row with diagnostic details
        probe_rows = [r for r in rows if r["Section"] == "Probe"]
        self.assertEqual(len(probe_rows), 3)
        lost_ping_probe = next(r for r in probe_rows if r["Status"] == "No ICMP Reply")
        self.assertEqual(lost_ping_probe["Sequence"], "2")
        self.assertEqual(lost_ping_probe["Details"], "No ICMP reply before timeout")

    def test_txt_export_includes_recovered_hosts_with_lost_pings(self):
        target = "recovered.example"
        self.window.host_data[target] = {
            "sent": 3, "received": 2, "checks": 3,
            "latencies": deque([10.0, None, 12.0], maxlen=60), "latency_count": 2,
            "latency_sum": 22.0, "min_latency": 10.0, "max_latency": 12.0,
            "last_status": "Connected", "last_error": None,
            "consecutive_fails": 0, "last_down_time": "2026-10-03 12:00:01",
            "timeline_stats": [
                "[2026-10-03 12:00:00] Seq 1: Success — Latency 10.00 ms",
                "[2026-10-03 12:00:01] Seq 2: FAILED — No ICMP Reply",
                "[2026-10-03 12:00:02] Seq 3: Success — Latency 12.00 ms",
            ],
            "log_rows": [
                (1, "2026-10-03 12:00:00", "Success", 10.0),
                (2, "2026-10-03 12:00:01", "No ICMP Reply", ""),
                (3, "2026-10-03 12:00:02", "Success", 12.0),
            ],
        }
        report_path = Path(self.temporary_directory.name) / "report_recovered.txt"
        self.window._open_file_dialog = lambda *args, **kwargs: str(report_path)

        self.window.export_report_summary()

        report = report_path.read_text(encoding="utf-8")
        self.assertNotIn("No target recorded an ICMP timeout", report)
        self.assertIn("recovered.example", report)
        self.assertIn("Recovered", report)
        self.assertIn("2026-10-03 12:00:01", report)

    def test_xlsx_export_probe_details_includes_no_icmp_reply_description(self):
        target = "recovered.example"
        self.window.host_data[target] = {
            "sent": 2, "received": 1, "checks": 2,
            "latencies": deque([10.0, None], maxlen=60), "latency_count": 1,
            "latency_sum": 10.0, "min_latency": 10.0, "max_latency": 10.0,
            "last_status": "Connected", "last_error": None,
            "consecutive_fails": 0, "last_down_time": "2026-10-03 12:00:01",
            "timeline_stats": [],
            "log_rows": [
                (1, "2026-10-03 12:00:00", "Success", 10.0),
                (2, "2026-10-03 12:00:01", "No ICMP Reply", ""),
            ],
        }
        report_path = Path(self.temporary_directory.name) / "report_recovered.xlsx"
        self.window._open_file_dialog = lambda *args, **kwargs: str(report_path)

        self.window.export_report_xlsx()

        workbook = load_workbook(report_path, data_only=True)
        probe_sheet = workbook["Probe Details"]
        rows = list(probe_sheet.iter_rows(values_only=True))
        self.assertEqual(rows[0], ("Host", "Sequence", "Timestamp", "Status", "Latency ms", "Details"))
        lost_ping_row = next(r for r in rows[1:] if r[3] == "No ICMP Reply")
        self.assertEqual(lost_ping_row[0], target)
        self.assertEqual(lost_ping_row[1], 2)
        self.assertEqual(lost_ping_row[5], "No ICMP reply before timeout")

    def test_in_flight_probes_processed_during_stop_pending(self):
        target = "pending.example"
        self.window._run_id = 55
        self.window.is_monitoring = False
        self.window._stop_pending = True
        self.window.host_data[target] = {
            "sent": 0, "received": 0, "checks": 0,
            "latencies": deque(maxlen=60), "latency_count": 0,
            "latency_sum": 0.0, "min_latency": None, "max_latency": None,
            "timeline_stats": [], "log_rows": [], "last_status": None,
            "last_error": None, "consecutive_fails": 0, "last_down_time": "-",
        }
        self.window.table.setRowCount(1)
        item = QTableWidgetItem(target)
        self.window.table.setItem(0, 0, item)
        self.window._host_items[target] = item

        batch = [(target, ProbeResult("No ICMP Reply"))]
        self.window._handle_probe_batch(55, batch)

        self.assertEqual(len(self.window.host_data[target]["log_rows"]), 1)
        self.assertEqual(self.window.host_data[target]["log_rows"][0][2], "No ICMP Reply")
        self.assertEqual(self.window.host_data[target]["last_status"], "No ICMP Reply")
        self.assertNotEqual(self.window.host_data[target]["last_down_time"], "-")

    def test_xlsx_export_contains_summary_and_detail_sheets(self):
        target = "router.example"
        self.window.host_data[target] = {
            "sent": 2, "received": 1, "checks": 3,
            "latencies": deque([5.0, 9.0], maxlen=60), "latency_count": 2,
            "latency_sum": 14.0, "min_latency": 5.0, "max_latency": 9.0,
            "last_status": "No ICMP Reply", "last_error": None,
            "consecutive_fails": 1, "last_down_time": "2026-10-03 12:00:00",
            "log_rows": [(1, "12:00:00", "Success", 5.0),
                         (2, "12:00:01", "Success", 9.0),
                         (3, "12:00:02", "No ICMP Reply", "")],
        }
        report_path = Path(self.temporary_directory.name) / "report.xlsx"
        self.window._open_file_dialog = lambda *args, **kwargs: str(report_path)
        messages = []
        self.window._msg = lambda *args: messages.append(args)

        self.window.export_report_xlsx()

        self.assertTrue(report_path.is_file(), messages)
        workbook = load_workbook(report_path, data_only=True)
        self.assertEqual(workbook.sheetnames, ["Summary Info", "Host Details", "Probe Details"])
        summary = {row[0]: row[1] for row in workbook["Summary Info"].iter_rows(min_row=5, values_only=True)}
        self.assertEqual(summary["Total targets"], 1)
        self.assertEqual(summary["Targets with no ICMP reply"], 1)
        self.assertEqual(summary["ICMP requests sent"], 2)
        self.assertEqual(summary["ICMP replies received"], 1)
        self.assertEqual(summary["ICMP packet loss (%)"], 50.0)
        self.assertEqual(workbook["Host Details"].max_row, 2)
        self.assertEqual(workbook["Probe Details"].max_row, 4)

    def test_txt_export_starts_with_summary_overview(self):
        target = "router.example"
        self.window.host_data[target] = {
            "sent": 2, "received": 1, "checks": 3,
            "latencies": deque([5.0, 9.0], maxlen=60), "latency_count": 2,
            "latency_sum": 14.0, "min_latency": 5.0, "max_latency": 9.0,
            "last_status": "No ICMP Reply", "last_error": None,
            "consecutive_fails": 1, "last_down_time": "2026-10-03 12:00:00",
            "timeline_stats": ["Seq 1: Connected"], "log_rows": [],
        }
        report_path = Path(self.temporary_directory.name) / "report.txt"
        self.window._open_file_dialog = lambda *args, **kwargs: str(report_path)

        self.window.export_report_summary()

        report = report_path.read_text(encoding="utf-8")
        self.assertLess(report.index("[1. SUMMARY INFO]"), report.index("[2. HOST AGGREGATE METRICS]"))
        self.assertIn("Total targets", report)
        self.assertIn("Targets with no ICMP reply", report)
        self.assertIn("ICMP packet loss (%)", report)

    def test_export_default_filenames_include_timestamp(self):
        target = "router.example"
        self.window.host_data[target] = {
            "sent": 1, "received": 1, "checks": 1,
            "latencies": deque([5.0], maxlen=60), "latency_count": 1,
            "latency_sum": 5.0, "min_latency": 5.0, "max_latency": 5.0,
            "last_status": "Connected", "last_error": None,
            "consecutive_fails": 0, "last_down_time": "-",
            "timeline_stats": ["Seq 1: Connected"], "log_rows": [(1, "12:00:00", "Success", 5.0)],
        }
        captured_defaults = {}

        def fake_dialog(title, name_filter, save=False, default_name="", default_suffix=""):
            captured_defaults[default_suffix] = default_name
            return None

        self.window._open_file_dialog = fake_dialog

        self.window.export_report_summary()
        self.window.export_report_xlsx()
        self.window.export_report_csv()

        self.assertTrue(re.match(r"^network_report_\d{8}_\d{6}\.txt$", captured_defaults.get("txt", "")))
        self.assertTrue(re.match(r"^network_report_\d{8}_\d{6}\.xlsx$", captured_defaults.get("xlsx", "")))
        self.assertTrue(re.match(r"^network_report_\d{8}_\d{6}\.csv$", captured_defaults.get("csv", "")))

    def test_dns_errors_do_not_count_as_sent_packets_or_host_downs(self):
        target = "nonexistent.example"
        self.window._run_id = 3
        self.window.is_monitoring = True
        self.window.host_data[target] = {
            "sent": 0, "received": 0, "checks": 0,
            "latencies": deque(maxlen=60), "latency_count": 0,
            "latency_sum": 0.0, "min_latency": None, "max_latency": None,
            "timeline_stats": [], "log_rows": [], "last_status": None,
            "last_error": None, "consecutive_fails": 0, "last_down_time": "-",
        }
        self.window.table.setRowCount(1)
        host_item = QTableWidgetItem(target)
        self.window.table.setItem(0, 0, host_item)
        self.window._host_items[target] = host_item

        self.window._handle_probe_result(
            3, target, ProbeResult("DNS Error", error="lookup failed", packet_sent=False)
        )

        self.assertEqual(self.window.host_data[target]["sent"], 0)
        self.assertEqual(self.window.host_data[target]["checks"], 1)
        self.assertFalse(self.window._is_down_status("DNS Error"))
        self.window.refresh_dashboard()
        self.assertIn("DNS/probe issue", self.window.down_summary_label.text())
        self.assertNotIn("awaiting first result", self.window.down_summary_label.text())
        self.assertEqual(self.window.host_count_label.text(), "0 up / 0 monitored")
        self.assertEqual(self.window.table.rowCount(), 0)

    def test_no_reply_count_matches_sorted_table_and_other_issue_counts(self):
        def host_data(status, received=0):
            return {
                "sent": 1, "received": received, "checks": 1,
                "latencies": deque(maxlen=60), "latency_count": 0,
                "latency_sum": 0.0, "min_latency": None, "max_latency": None,
                "timeline_stats": [], "log_rows": [], "last_status": status,
                "last_error": None, "consecutive_fails": 1 if status != "Connected" else 0,
                "last_down_time": "2026-10-03 12:00:00" if status == "No ICMP Reply" else "-",
            }

        self.window.host_data = {
            "z-down.example": host_data("No ICMP Reply"),
            "a-down.example": host_data("No ICMP Reply"),
            "b-dns.example": host_data("DNS Error"),
            "c-up.example": host_data("Connected", received=1),
        }
        self.window.down_table.sortItems(0, Qt.DescendingOrder)

        self.window.refresh_dashboard()

        self.assertEqual(self.window.down_table.rowCount(), 2)
        self.assertIn("2 of 4 down", self.window.down_summary_label.text())
        self.assertIn("1 DNS/probe issue", self.window.down_summary_label.text())
        self.assertEqual(self.window.host_count_label.text(), "1 up / 3 monitored")
        displayed = {
            self.window.down_table.item(row, 0).text(): self.window.down_table.item(row, 1).text()
            for row in range(self.window.down_table.rowCount())
        }
        self.assertEqual(set(displayed), {"z-down.example", "a-down.example"})
        self.assertTrue(all(status == "No ICMP Reply" for status in displayed.values()))

        self.window.host_data["z-down.example"]["last_status"] = "Connected"
        self.window.refresh_dashboard()

        self.assertEqual(self.window.down_table.rowCount(), 1)
        self.assertIn("1 of 4 down", self.window.down_summary_label.text())
        self.assertEqual(self.window.host_count_label.text(), "2 up / 3 monitored")

    def test_handle_probe_batch_updates_table_and_host_data(self):
        self.window._run_id = 99
        self.window.is_monitoring = True
        self.window.host_data = {
            "node1.example": {
                "sent": 0, "received": 0, "checks": 0,
                "latencies": deque(maxlen=60), "latency_count": 0,
                "latency_sum": 0.0, "min_latency": None, "max_latency": None,
                "timeline_stats": [], "log_rows": [], "last_status": None,
                "last_error": None, "consecutive_fails": 0,
                "last_down_time": "-",
            },
            "node2.example": {
                "sent": 0, "received": 0, "checks": 0,
                "latencies": deque(maxlen=60), "latency_count": 0,
                "latency_sum": 0.0, "min_latency": None, "max_latency": None,
                "timeline_stats": [], "log_rows": [], "last_status": None,
                "last_error": None, "consecutive_fails": 0,
                "last_down_time": "-",
            },
        }
        self.window.table.setRowCount(2)
        for r, host in enumerate(["node1.example", "node2.example"]):
            item = QTableWidgetItem(host)
            self.window.table.setItem(r, 0, item)
            self.window._host_items[host] = item

        batch = [
            ("node1.example", ProbeResult("Connected", 15.5)),
            ("node2.example", ProbeResult("No ICMP Reply")),
        ]
        self.window._handle_probe_batch(99, batch)

        self.assertEqual(self.window.host_data["node1.example"]["received"], 1)
        self.assertEqual(self.window.host_data["node2.example"]["consecutive_fails"], 1)
        self.assertEqual(self.window.table.item(0, 1).text(), "Connected")
        self.assertEqual(self.window.table.item(1, 1).text(), "No ICMP Reply")

    def test_handle_probe_batch_removes_dns_error_host_from_table(self):
        self.window._run_id = 101
        self.window.is_monitoring = True
        self.window.host_data = {
            "node1.example": {
                "sent": 0, "received": 0, "checks": 0,
                "latencies": deque(maxlen=60), "latency_count": 0,
                "latency_sum": 0.0, "min_latency": None, "max_latency": None,
                "timeline_stats": [], "log_rows": [], "last_status": None,
                "last_error": None, "consecutive_fails": 0,
                "last_down_time": "-",
            },
            "node2_bad.example": {
                "sent": 0, "received": 0, "checks": 0,
                "latencies": deque(maxlen=60), "latency_count": 0,
                "latency_sum": 0.0, "min_latency": None, "max_latency": None,
                "timeline_stats": [], "log_rows": [], "last_status": None,
                "last_error": None, "consecutive_fails": 0,
                "last_down_time": "-",
            },
            "node3.example": {
                "sent": 0, "received": 0, "checks": 0,
                "latencies": deque(maxlen=60), "latency_count": 0,
                "latency_sum": 0.0, "min_latency": None, "max_latency": None,
                "timeline_stats": [], "log_rows": [], "last_status": None,
                "last_error": None, "consecutive_fails": 0,
                "last_down_time": "-",
            },
        }
        self.window.table.setRowCount(3)
        for r, host in enumerate(["node1.example", "node2_bad.example", "node3.example"]):
            item = QTableWidgetItem(host)
            self.window.table.setItem(r, 0, item)
            self.window._host_items[host] = item

        batch = [
            ("node1.example", ProbeResult("Connected", 12.0)),
            ("node2_bad.example", ProbeResult("DNS Error", error="Domain unresolved", packet_sent=False)),
            ("node3.example", ProbeResult("Connected", 18.0)),
        ]
        self.window._handle_probe_batch(101, batch)

        # The DNS Error host must be removed from the table immediately
        self.assertEqual(self.window.table.rowCount(), 2)
        remaining = [self.window.table.item(r, 0).text() for r in range(self.window.table.rowCount())]
        self.assertIn("node1.example", remaining)
        self.assertIn("node3.example", remaining)
        self.assertNotIn("node2_bad.example", remaining)
        self.assertNotIn("node2_bad.example", self.window._host_items)

        # But data must be retained in host_data for the DNS inspector
        self.assertEqual(self.window.host_data["node2_bad.example"]["last_status"], "DNS Error")

    def test_chart_excludes_dns_error_hosts_and_updates_dns_pill(self):
        self.window.host_data = {
            "good1.example": {
                "sent": 1, "received": 1, "checks": 1,
                "latencies": deque([12.5], maxlen=60), "latency_count": 1,
                "latency_sum": 12.5, "min_latency": 12.5, "max_latency": 12.5,
                "timeline_stats": [], "log_rows": [], "last_status": "Connected",
                "last_error": None, "consecutive_fails": 0, "last_down_time": "-",
            },
            "good2.example": {
                "sent": 1, "received": 0, "checks": 1,
                "latencies": deque([None], maxlen=60), "latency_count": 0,
                "latency_sum": 0.0, "min_latency": None, "max_latency": None,
                "timeline_stats": [], "log_rows": [], "last_status": "No ICMP Reply",
                "last_error": None, "consecutive_fails": 1, "last_down_time": "-",
            },
            "dns_bad1.example": {
                "sent": 0, "received": 0, "checks": 1,
                "latencies": deque([], maxlen=60), "latency_count": 0,
                "latency_sum": 0.0, "min_latency": None, "max_latency": None,
                "timeline_stats": [], "log_rows": [], "last_status": "DNS Error",
                "last_error": "Domain not found", "consecutive_fails": 1, "last_down_time": "-",
            },
            "dns_bad2.example": {
                "sent": 0, "received": 0, "checks": 1,
                "latencies": deque([], maxlen=60), "latency_count": 0,
                "latency_sum": 0.0, "min_latency": None, "max_latency": None,
                "timeline_stats": [], "log_rows": [], "last_status": "DNS Error",
                "last_error": "Name or service not known", "consecutive_fails": 1, "last_down_time": "-",
            },
        }
        self.window.table.setRowCount(4)
        for r, host in enumerate(["good1.example", "good2.example", "dns_bad1.example", "dns_bad2.example"]):
            item = QTableWidgetItem(host)
            self.window.table.setItem(r, 0, item)
            self.window._host_items[host] = item

        self.window.refresh_dashboard()

        # Telemetry chart must only contain valid pingable (Connected) and timeout (No ICMP Reply) hosts
        self.assertIn("good1.example", self.window.chart.history)
        self.assertIn("good2.example", self.window.chart.history)
        self.assertNotIn("dns_bad1.example", self.window.chart.history)
        self.assertNotIn("dns_bad2.example", self.window.chart.history)

        # DNS Error hosts must be removed from the Live Telemetry table
        self.assertEqual(self.window.table.rowCount(), 2)
        table_hosts = [
            self.window.table.item(r, 0).text() for r in range(self.window.table.rowCount())
        ]
        self.assertIn("good1.example", table_hosts)
        self.assertIn("good2.example", table_hosts)
        self.assertNotIn("dns_bad1.example", table_hosts)
        self.assertNotIn("dns_bad2.example", table_hosts)
        self.assertEqual(self.window.host_count_label.text(), "1 up / 2 monitored")

        # Toolbar DNS pill badge must reflect the 2 DNS failures
        self.assertEqual(self.window.dns_issues_btn.text(), "⚠ 2 DNS Issues")

        # Clearing history resets the pill
        self.window._confirm = lambda *args: True
        self.window.clear_history()
        self.assertEqual(self.window.dns_issues_btn.text(), "0 DNS Issues")

    def test_dns_issues_dialog_table_filtering_and_copy(self):
        issues = [
            ("unresolved1.example", {"last_error": "No address found", "last_down_time": "2026-10-18 10:00:00"}),
            ("unresolved2.example", {"last_error": "Server failure", "last_down_time": "2026-10-18 10:01:00"}),
        ]
        dialog = ping_monitor.DNSIssuesDialog(issues, dark=True)
        self.assertEqual(dialog.table.rowCount(), 2)
        self.assertEqual(dialog.table.item(0, 0).text(), "unresolved1.example")
        self.assertEqual(dialog.table.item(1, 0).text(), "unresolved2.example")

        # Test search filter
        dialog._filter_table("unresolved1")
        self.assertFalse(dialog.table.isRowHidden(0))
        self.assertTrue(dialog.table.isRowHidden(1))
        self.assertIn("Showing 1 of 2", dialog.counter_label.text())

        dialog._filter_table("")
        self.assertFalse(dialog.table.isRowHidden(0))
        self.assertFalse(dialog.table.isRowHidden(1))
        self.assertEqual(dialog.counter_label.text(), "Total: 2 hosts")

        # Test clipboard copy
        dialog.copy_hostnames()
        clipboard_text = QApplication.clipboard().text()
        self.assertIn("unresolved1.example", clipboard_text)
        self.assertIn("unresolved2.example", clipboard_text)
        self.assertIn("Copied 2 hostnames", dialog.feedback_label.text())

    def test_packet_loss_sorting_and_row_integrity(self):
        hosts = [f"node_{i}.net" for i in range(1, 21)]
        self.window.hosts = hosts
        self.window.host_entry.setText(", ".join(hosts))
        self.window.is_monitoring = True
        self.window._run_id = 42

        for i, host in enumerate(hosts):
            self.window.host_data[host] = {
                "sent": 10, "received": 10 - (i % 5) * 2, "checks": 10,
                "latencies": deque([15.0 + i], maxlen=60), "latency_count": 1, "latency_sum": 15.0 + i,
                "min_latency": 15.0 + i, "max_latency": 15.0 + i,
                "consecutive_fails": (i % 5), "last_status": "Connected",
                "last_error": None, "last_down_time": "-",
                "timeline_stats": [], "log_rows": [],
            }
            row = self.window.table.rowCount()
            self.window.table.insertRow(row)
            loss_pct = ((10 - self.window.host_data[host]["received"]) / 10) * 100
            vals = [host, "Connected", "10", f"{15.0+i:.1f} ms", f"{loss_pct:.1f}%", str(i % 5)]
            sort_vals = {2: 10, 3: 15.0 + i, 4: loss_pct, 5: i % 5}
            for col, val in enumerate(vals):
                it = ping_monitor.SortableTableWidgetItem(val, numeric=col in (2, 3, 4, 5), sort_value=sort_vals.get(col))
                self.window.table.setItem(row, col, it)
                if col == 0:
                    self.window._host_items[host] = it

        # Click Packet Loss header (col 4) - should default to Descending (highest loss first)
        self.window.on_table_header_clicked(4)
        self.application.processEvents()

        # Check top row has highest loss
        top_loss_item = self.window.table.item(0, 4)
        top_loss_val = top_loss_item.data(Qt.UserRole)
        self.assertEqual(top_loss_val, 80.0)

        # Send an update for node_1.net while sort is active
        # node_1 currently has loss 0%. Update it to No ICMP Reply
        self.window._handle_probe_result(42, "node_1.net", ProbeResult("No ICMP Reply", None))
        self.application.processEvents()

        # Row integrity: col 0 must match host_items lookup
        for host in hosts:
            it = self.window._host_items[host]
            row_idx = it.row()
            cell_host = self.window.table.item(row_idx, 0).text()
            self.assertEqual(cell_host, host)

        # Trigger dashboard refresh (which does periodic sort)
        self.window.refresh_dashboard()
        self.application.processEvents()

        # node_1.net now has loss, ensure it remains matched with its row
        it_1 = self.window._host_items["node_1.net"]
        row_1 = it_1.row()
        self.assertEqual(self.window.table.item(row_1, 0).text(), "node_1.net")

    def test_csv_sanitization_dde_attacks(self):
        # Formula injection strings must be prefixed with single quote
        self.assertEqual(ping_monitor._sanitize_csv_cell("=cmd|'/C calc'!A0"), "'=cmd|'/C calc'!A0")
        self.assertEqual(ping_monitor._sanitize_csv_cell("+cmd|'/C calc'!A0"), "'+cmd|'/C calc'!A0")
        self.assertEqual(ping_monitor._sanitize_csv_cell("-cmd|'/C calc'!A0"), "'-cmd|'/C calc'!A0")
        self.assertEqual(ping_monitor._sanitize_csv_cell("@SUM(A1:A10)"), "'@SUM(A1:A10)")
        self.assertEqual(ping_monitor._sanitize_csv_cell("\tmalicious"), "'\tmalicious")
        # Regular numeric values must remain unchanged
        self.assertEqual(ping_monitor._sanitize_csv_cell(12.5), 12.5)
        self.assertEqual(ping_monitor._sanitize_csv_cell("-5.2"), "-5.2")
        self.assertEqual(ping_monitor._sanitize_csv_cell("+10"), "+10")
        self.assertEqual(ping_monitor._sanitize_csv_cell("8.8.8.8"), "8.8.8.8")

    def test_cidr_ui_workflow(self):
        self.window.host_entry.setText("10.128.7.0/24")
        with patch.object(self.window.probe_pool, "start"):
            self.window.toggle_monitoring()
        self.application.processEvents()
        self.window.refresh_dashboard()

        # 254 hosts generated
        self.assertEqual(len(self.window.hosts), 254)
        self.assertEqual(self.window.hosts[0], "10.128.7.1")
        self.assertEqual(self.window.hosts[-1], "10.128.7.254")

        # user input remains clean CIDR
        self.assertEqual(self.window.host_entry.text(), "10.128.7.0/24")

        # card_fleet shows 254 targets
        self.assertEqual(self.window.card_fleet.lbl_val.text(), "254 Targets")

        self.window.stop_monitoring()
        self.application.processEvents()
        self.assertEqual(self.window.host_entry.text(), "10.128.7.0/24")

    def test_dns_error_host_recovery_reinserts_into_table(self):
        target = "flaky-recovered.example"
        self.window._run_id = 123
        self.window.is_monitoring = True
        self.window.host_data[target] = {
            "sent": 0, "received": 0, "checks": 0,
            "latencies": deque(maxlen=60), "latency_count": 0,
            "latency_sum": 0.0, "min_latency": None, "max_latency": None,
            "timeline_stats": [], "log_rows": [], "last_status": None,
            "last_error": None, "consecutive_fails": 0, "last_down_time": "-",
        }
        self.window.table.setRowCount(1)
        item = ping_monitor.SortableTableWidgetItem(target)
        self.window.table.setItem(0, 0, item)
        self.window._host_items[target] = item

        # 1. DNS fails: removed from table
        self.window._handle_probe_result(123, target, ProbeResult("DNS Error", error="Resolution failure", packet_sent=False))
        self.assertEqual(self.window.table.rowCount(), 0)
        self.assertNotIn(target, self.window._host_items)
        self.assertEqual(self.window.dns_issues_btn.text(), "⚠ 1 DNS Issue")

        # 2. DNS recovers: re-inserted into table
        self.window._handle_probe_result(123, target, ProbeResult("Connected", 12.8, packet_sent=True))
        self.assertEqual(self.window.table.rowCount(), 1)
        self.assertIn(target, self.window._host_items)
        self.assertEqual(self.window.table.item(0, 0).text(), target)
        self.assertEqual(self.window.table.item(0, 1).text(), "Connected")

        # 3. Refresh dashboard clears DNS pill
        self.window.refresh_dashboard()
        self.assertEqual(self.window.dns_issues_btn.text(), "0 DNS Issues")
        self.window.stop_monitoring()

    def test_footer_stats_throttled_to_dashboard_refresh(self):
        target = "srv1.local"
        self.window._run_id = 124
        self.window.is_monitoring = True
        self.window.host_data[target] = {
            "sent": 0, "received": 0, "checks": 0,
            "latencies": deque(maxlen=60), "latency_count": 0,
            "latency_sum": 0.0, "min_latency": None, "max_latency": None,
            "timeline_stats": [], "log_rows": [], "last_status": None,
            "last_error": None, "consecutive_fails": 0, "last_down_time": "-",
        }
        self.window.table.setRowCount(1)
        item = ping_monitor.SortableTableWidgetItem(target)
        self.window.table.setItem(0, 0, item)
        self.window._host_items[target] = item

        called_count = 0
        orig_footer = self.window.update_footer_stats
        def mock_footer():
            nonlocal called_count
            called_count += 1
            orig_footer()
        self.window.update_footer_stats = mock_footer

        # Packet result does not directly trigger update_footer_stats
        self.window._handle_probe_result(124, target, ProbeResult("Connected", 15.0, packet_sent=True))
        self.assertEqual(called_count, 0)

        # Batch result does not directly trigger update_footer_stats
        self.window._handle_probe_batch(124, [(target, ProbeResult("Connected", 16.0, packet_sent=True))])
        self.assertEqual(called_count, 0)

        # refresh_dashboard triggers update_footer_stats
        self.window.refresh_dashboard()
        self.assertEqual(called_count, 1)

        self.window.stop_monitoring()

    def test_all_tables_have_interactive_resizable_columns(self):
        from PySide6.QtWidgets import QHeaderView

        for tbl_name, tbl in (
            ("live telemetry table", self.window.table),
            ("down hosts table", self.window.down_table),
        ):
            hdr = tbl.horizontalHeader()
            for col in range(tbl.columnCount()):
                self.assertEqual(
                    hdr.sectionResizeMode(col),
                    QHeaderView.Interactive,
                    f"{tbl_name} col {col} should be user-adjustable (Interactive)",
                )
            hdr.resizeSection(0, 295)
            self.assertEqual(tbl.columnWidth(0), 295)

        self.window.refresh_dashboard()
        self.assertEqual(self.window.table.columnWidth(0), 295)
        self.assertEqual(self.window.down_table.columnWidth(0), 295)

        dns_dlg = ping_monitor.DNSIssuesDialog(
            [("bad.example.invalid", {"last_status": "DNS Error", "dns_errors": 2, "last_failed": "12:00:00"})],
            dark=True,
        )
        dns_hdr = dns_dlg.table.horizontalHeader()
        for col in range(dns_dlg.table.columnCount()):
            self.assertEqual(
                dns_hdr.sectionResizeMode(col),
                QHeaderView.Interactive,
                f"DNSIssuesDialog.table col {col} should be user-adjustable (Interactive)",
            )
        dns_hdr.resizeSection(1, 180)
        self.assertEqual(dns_dlg.table.columnWidth(1), 180)
        dns_dlg.close()

    def test_zero_ms_localhost_and_none_loss_sentinel_in_chart_and_dialog(self):
        from core import create_host_record, record_probe_result

        rec = create_host_record("127.0.0.1")
        record_probe_result(rec, ProbeResult("Connected", 0.0))
        record_probe_result(rec, ProbeResult("No ICMP Reply", None))
        record_probe_result(rec, ProbeResult("Connected", 0.0))
        self.assertEqual(list(rec["latencies"]), [0.0, None, 0.0])

        self.window.host_data = {"127.0.0.1": rec}
        self.window.refresh_dashboard()
        self.window.chart.repaint()
        self.application.processEvents()

        dlg = ping_monitor.HostDetailDialog("127.0.0.1", rec, dark=True)
        dlg.show()
        self.application.processEvents()
        self.assertEqual(dlg._stat_val_labels["Min Latency"].text(), "0.00 ms")
        self.assertEqual(dlg._stat_val_labels["Recent Samples"].text(), "2")
        self.assertTrue(dlg.down_banner.isVisible())
        dlg.close()

    def test_down_table_live_sort_preserves_each_host_cells(self):
        from core import create_host_record, record_probe_result

        self.window.hosts = ["z-edge.example", "a-edge.example"]
        self.window.host_data = {h: create_host_record(h) for h in self.window.hosts}
        record_probe_result(self.window.host_data["z-edge.example"], ProbeResult("No ICMP Reply"), timestamp="2026-12-05 09:00:01")
        record_probe_result(self.window.host_data["a-edge.example"], ProbeResult("Unreachable"), timestamp="2026-12-05 09:00:02")
        self.window.refresh_dashboard()

        rows = {
            self.window.down_table.item(r, 0).text(): [self.window.down_table.item(r, c).text() for c in range(5)]
            for r in range(self.window.down_table.rowCount())
        }
        self.assertEqual(rows["a-edge.example"][1], "Unreachable")
        self.assertEqual(rows["a-edge.example"][4], "2026-12-05 09:00:02")
        self.assertEqual(rows["z-edge.example"][1], "No ICMP Reply")
        self.assertEqual(rows["z-edge.example"][4], "2026-12-05 09:00:01")

    def test_csv_import_wikipedia_and_description_columns(self):
        csv1 = Path(self.temporary_directory.name) / "no_header.csv"
        csv1.write_text("wikipedia.org,1.1.1.1\npip.pypa.io,8.8.8.8\n", encoding="utf-8")
        self.window.host_entry.clear()
        self.window._open_file_dialog = lambda *a, **kw: str(csv1)
        self.window.import_hosts_from_file()
        self.assertEqual(self.window.host_entry.text(), "wikipedia.org, 1.1.1.1, pip.pypa.io, 8.8.8.8")

        csv2 = Path(self.temporary_directory.name) / "with_desc.csv"
        csv2.write_text("Description,Hostname\nVIP Gateway,gw01.corp\n", encoding="utf-8")
        self.window.host_entry.clear()
        self.window._open_file_dialog = lambda *a, **kw: str(csv2)
        self.window.import_hosts_from_file()
        self.assertEqual(self.window.host_entry.text(), "gw01.corp")

    def test_xlsx_formula_sanitization_and_conditional_dns_sheet(self):
        from core import create_host_record, export_report_xlsx, record_probe_result

        rec_ok = create_host_record("1.1.1.1")
        record_probe_result(rec_ok, ProbeResult("Connected", 8.5), timestamp="2026-12-05 10:00:00")
        rec_dns = create_host_record("bad.invalid")
        record_probe_result(
            rec_dns,
            ProbeResult("DNS Error", error="=cmd|'/C calc'!A0", packet_sent=False),
            timestamp="2026-12-05 10:00:04",
        )
        out_xlsx = Path(self.temporary_directory.name) / "dns_formula.xlsx"
        export_report_xlsx({"1.1.1.1": rec_ok, "bad.invalid": rec_dns}, out_xlsx)
        wb = load_workbook(out_xlsx, data_only=False)
        self.assertEqual(wb.sheetnames, ["Summary Info", "Host Details", "Probe Details", "DNS Failures"])
        dns_rows = list(wb["DNS Failures"].iter_rows(values_only=True))
        self.assertEqual(dns_rows[1][2], "2026-12-05 10:00:04")
        self.assertTrue(str(dns_rows[1][3]).startswith("'="))

    def test_theme_tokens_meet_wcag_aa_contrast(self):
        def rel_luminance(hex_color: str) -> float:
            h = hex_color.lstrip("#")
            rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
            lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
            return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

        def contrast_ratio(fg: str, bg: str) -> float:
            l1, l2 = sorted([rel_luminance(fg), rel_luminance(bg)], reverse=True)
            return (l1 + 0.05) / (l2 + 0.05)

        for dark in (True, False):
            t = ping_monitor._theme_tokens(dark)
            self.assertGreaterEqual(contrast_ratio(t["text_caption"], t["bg_card"]), 4.5)
            self.assertGreaterEqual(contrast_ratio(t["text_caption"], t["header_bg"]), 4.5)
            self.assertGreaterEqual(contrast_ratio(t["text_muted"], t["bg_card"]), 4.5)
            self.assertGreaterEqual(contrast_ratio(t["status_ok"], t["bg_table"]), 4.5)
            self.assertGreaterEqual(contrast_ratio(t["status_warn"], t["bg_table"]), 4.5)
            self.assertGreaterEqual(contrast_ratio(t["status_err"], t["bg_table"]), 4.5)
            self.assertGreaterEqual(contrast_ratio(t["log_fg"], t["log_bg"]), 4.5)
            self.assertGreaterEqual(contrast_ratio(t["disabled_fg"], t["disabled_bg"]), 4.5)

    def test_export_dropdown_menu_syncs_enabled_state(self):
        self.assertIsNotNone(self.window.export_btn.menu())
        self.assertFalse(self.window.export_btn.isEnabled())
        self.assertFalse(self.window.export_csv_action.isEnabled())
        self.assertFalse(self.window.export_xlsx_action.isEnabled())
        self.assertFalse(self.window.export_txt_action.isEnabled())

        self.window._set_export_enabled(True)
        self.assertTrue(self.window.export_btn.isEnabled())
        self.assertTrue(self.window.export_csv_action.isEnabled())
        self.assertTrue(self.window.export_xlsx_action.isEnabled())
        self.assertTrue(self.window.export_txt_action.isEnabled())

    def test_table_alignment_and_chart_selection_focus(self):
        from core import create_host_record, record_probe_result

        rec_a = create_host_record("192.168.100.254")
        rec_b = create_host_record("10.0.0.1")
        for val in (12.1, None, 14.3):
            record_probe_result(rec_a, ProbeResult("Connected" if val is not None else "No ICMP Reply", val))
            record_probe_result(rec_b, ProbeResult("Connected", 4.2))
        self.window.host_data = {"192.168.100.254": rec_a, "10.0.0.1": rec_b}
        self.window.update_row("192.168.100.254", ("192.168.100.254", "Connected", "3", "14.3 ms", "33.3%", "0"))
        self.window.refresh_dashboard()

        host_item = self.window.table.item(0, 0)
        lat_item = self.window.table.item(0, 3)
        self.assertTrue(bool(host_item.textAlignment() & Qt.AlignLeft))
        self.assertTrue(bool(lat_item.textAlignment() & Qt.AlignRight))
        self.assertIsNone(host_item.data(Qt.BackgroundRole))

        self.window.chart.set_selected_host("192.168.100.254")
        self.window.chart.repaint()
        self.application.processEvents()
        self.assertEqual(self.window.chart._selected_host, "192.168.100.254")

    def test_dns_issues_dialog_focuses_search_box_not_close_default(self):
        dlg = ping_monitor.DNSIssuesDialog([], dark=True)
        dlg.show()
        self.application.processEvents()
        self.assertFalse(dlg.close_btn.isDefault())
        dlg.close()

    def test_chart_mouse_hover_renders_without_type_error(self):
        from PySide6.QtCore import QPointF
        from PySide6.QtGui import QMouseEvent

        chart = self.window.chart
        chart.resize(640, 320)
        chart.set_data(
            {
                "8.8.8.8": {"latencies": [10.2, 12.4, None, 11.8]},
                "1.1.1.1": {"latencies": [8.1, 8.5, 9.0, 8.7]},
            },
            60,
        )
        chart.show()
        self.application.processEvents()

        pos = QPointF(180.5, 110.5)
        for dark in (True, False):
            chart.set_dark(dark)
            ev = QMouseEvent(QMouseEvent.MouseMove, pos, pos, Qt.NoButton, Qt.NoButton, Qt.NoModifier)
            chart.mouseMoveEvent(ev)
            pix = chart.grab()
            self.assertFalse(pix.isNull())
            self.assertIsNotNone(chart._hover_pos)

        from PySide6.QtCore import QEvent
        chart.leaveEvent(QEvent(QEvent.Leave))
        self.assertIsNone(chart._hover_pos)

    def test_cross_table_selection_syncs_chart_focus_without_stale_lock(self):
        from core import create_host_record, record_probe_result

        rec_up = create_host_record("8.8.8.8")
        record_probe_result(rec_up, ProbeResult("Connected", 12.0))
        rec_down = create_host_record("10.0.0.99")
        record_probe_result(rec_down, ProbeResult("No ICMP Reply"), timestamp="2026-12-12 21:00:00")

        self.window.host_data = {"8.8.8.8": rec_up, "10.0.0.99": rec_down}
        self.window.update_row("8.8.8.8", ("8.8.8.8", "Connected", "1", "12.00 ms", "0.0%", "0"))
        self.window.refresh_dashboard()
        self.application.processEvents()

        self.window.table.selectRow(0)
        self.application.processEvents()
        self.assertEqual(self.window.chart._selected_host, "8.8.8.8")

        self.window.down_table.selectRow(0)
        self.application.processEvents()
        self.assertEqual(self.window.chart._selected_host, "10.0.0.99")
        self.assertEqual(len(self.window.table.selectionModel().selectedRows()), 0)

        self.window.table.selectRow(0)
        self.application.processEvents()
        self.assertEqual(self.window.chart._selected_host, "8.8.8.8")
        self.assertEqual(len(self.window.down_table.selectionModel().selectedRows()), 0)

    def test_theme_toggle_during_stopping_preserves_stopping_button_text(self):
        self.window.is_monitoring = False
        self.window._stop_pending = True
        self.window.start_btn.setEnabled(False)
        self.window.apply_style()
        self.assertEqual(self.window.start_btn.text(), "Stopping…")
        self.assertEqual(self.window.status_pill.text(), "STOPPING")

        self.window.toggle_theme()
        self.application.processEvents()
        self.assertEqual(self.window.start_btn.text(), "Stopping…")
        self.assertEqual(self.window.status_pill.text(), "STOPPING")

    def test_row2_controls_do_not_overlap_at_minimum_window_width(self):
        self.window.resize(self.window.minimumSize())
        self.window.show()
        self.application.processEvents()
        self.assertLess(
            self.window.concurrency_spin.geometry().right(),
            self.window.clear_btn.geometry().left(),
        )
        self.assertLess(
            self.window.clear_btn.geometry().right(),
            self.window.export_btn.geometry().left(),
        )

    def test_extended_13_column_telemetry_table_and_sparkline(self):
        from core import create_host_record

        host = "core-gw.example"
        self.window._run_id = 77
        self.window.is_monitoring = True
        self.window.host_data[host] = create_host_record(host, 60)
        for idx, lat in enumerate((10.0, 20.0, 30.0, None, 40.0), start=1):
            res = ProbeResult("Connected", lat) if lat is not None else ProbeResult("No ICMP Reply")
            self.window._handle_probe_result(77, host, res)

        self.window.refresh_dashboard()
        self.application.processEvents()

        self.assertEqual(self.window.table.columnCount(), 13)
        self.assertEqual(self.window.table.item(0, 2).text(), "4/5")
        self.assertEqual(self.window.table.item(0, 6).text(), "10.0 ms")  # Min
        self.assertEqual(self.window.table.item(0, 7).text(), "25.0 ms")  # Avg
        self.assertEqual(self.window.table.item(0, 8).text(), "40.0 ms")  # Max
        self.assertNotEqual(self.window.table.item(0, 9).text(), "—")     # P95
        self.assertNotEqual(self.window.table.item(0, 10).text(), "—")    # Jitter
        spark_samples = self.window.table.item(0, 11).data(Qt.UserRole + 1)
        self.assertEqual(spark_samples, [10.0, 20.0, 30.0, None, 40.0])
        self.assertNotEqual(self.window.table.item(0, 12).text(), "-")

    def test_quick_status_filter_chips_and_search_combine(self):
        from core import create_host_record

        self.window._run_id = 78
        self.window.is_monitoring = True
        for h in ("ok.example", "degraded.example", "down.example"):
            self.window.host_data[h] = create_host_record(h, 60)

        self.window._handle_probe_result(78, "ok.example", ProbeResult("Connected", 12.0))
        self.window._handle_probe_result(78, "degraded.example", ProbeResult("Connected", 180.0))
        self.window._handle_probe_result(78, "down.example", ProbeResult("No ICMP Reply"))
        self.window.refresh_dashboard()

        self.assertEqual(self.window.filter_all_btn.text(), "All (3)")
        self.assertEqual(self.window.filter_online_btn.text(), "Online (2)")
        self.assertEqual(self.window.filter_degraded_btn.text(), "Degraded (1)")
        self.assertEqual(self.window.filter_down_btn.text(), "Down (1)")

        self.window.filter_degraded_btn.click()
        self.application.processEvents()
        visible = [
            self.window.table.item(r, 0).text()
            for r in range(self.window.table.rowCount())
            if not self.window.table.isRowHidden(r)
        ]
        self.assertEqual(visible, ["degraded.example"])

        self.window.filter_down_btn.click()
        self.application.processEvents()
        visible_down = [
            self.window.table.item(r, 0).text()
            for r in range(self.window.table.rowCount())
            if not self.window.table.isRowHidden(r)
        ]
        self.assertEqual(visible_down, ["down.example"])

        self.window.filter_all_btn.click()
        self.window.search_box.setText("ok.")
        self.application.processEvents()
        visible_search = [
            self.window.table.item(r, 0).text()
            for r in range(self.window.table.rowCount())
            if not self.window.table.isRowHidden(r)
        ]
        self.assertEqual(visible_search, ["ok.example"])

    def test_embedded_inspector_and_live_event_feed(self):
        from core import create_host_record

        host = "edge-1.example"
        self.window._run_id = 79
        self.window.is_monitoring = True
        self.window.host_data[host] = create_host_record(host, 60)

        self.window._handle_probe_result(79, host, ProbeResult("No ICMP Reply"))
        self.window._handle_probe_result(79, host, ProbeResult("Connected", 165.0))
        self.window.refresh_dashboard()

        self.window.table.selectRow(0)
        self.application.processEvents()
        self.assertEqual(self.window.inspector_panel.host_label.text(), host)
        self.assertEqual(self.window.inspector_panel._val_labels["down_events"].text(), "1")
        self.assertNotEqual(self.window.inspector_panel._val_labels["p95"].text(), "—")
        self.assertNotEqual(self.window.inspector_panel._val_labels["p99"].text(), "—")

        events = [
            (self.window.events_table.item(r, 1).text(), self.window.events_table.item(r, 3).text())
            for r in range(self.window.events_table.rowCount())
        ]
        self.assertTrue(any(lvl == "ERR" and "down" in msg.lower() for lvl, msg in events))
        self.assertTrue(any(lvl == "OK" and "recovered" in msg.lower() for lvl, msg in events))
        self.assertTrue(any(lvl == "WARN" and "spike" in msg.lower() for lvl, msg in events))

    def test_chart_modes_p95_line_and_layout_toggles(self):
        from core import create_host_record

        self.window._run_id = 80
        self.window.is_monitoring = True
        for h, lat in (("fast.example", 8.0), ("slow.example", 140.0), ("mid.example", 45.0)):
            self.window.host_data[h] = create_host_record(h, 60)
            self.window._handle_probe_result(80, h, ProbeResult("Connected", lat))
        self.window.refresh_dashboard()

        self.window.chart_worst_btn.click()
        self.application.processEvents()
        self.assertEqual(list(self.window.chart.history.keys())[0], "slow.example")

        self.window.table.selectRow(0)
        self.window.chart_sel_btn.click()
        self.application.processEvents()
        self.assertEqual(len(self.window.chart.history), 1)

        self.window.p95_toggle_btn.click()
        self.assertFalse(self.window.chart._show_p95_line)
        self.window.chart.resize(640, 300)
        for dark in (True, False):
            self.window.chart.set_dark(dark)
            self.assertFalse(self.window.chart.grab().isNull())

        self.window.show()
        self.application.processEvents()
        self.window.toggle_config_btn.click()
        self.assertFalse(self.window.config_card.isVisible())
        self.assertEqual(self.window.toggle_config_btn.text(), "Config ▾")
        self.window.toggle_config_btn.click()
        self.assertTrue(self.window.config_card.isVisible())

        self.window.density_btn.click()
        self.assertEqual(self.window.density_btn.text(), "Comfort")
        self.assertEqual(self.window.table.verticalHeader().defaultSectionSize(), 32)
        self.window.density_btn.click()
        self.assertEqual(self.window.density_btn.text(), "Compact")
        self.assertEqual(self.window.table.verticalHeader().defaultSectionSize(), 25)

    def test_best_15_and_worst_15_trace_modes_rank_accurately(self):
        from core import create_host_record

        self.assertEqual(self.window.chart_best_btn.text(), "Best 15")
        self.assertEqual(self.window.chart_worst_btn.text(), "Worst 15")
        self.assertEqual(self.window.chart_sel_btn.text(), "Selected")
        self.assertEqual(self.window._chart_mode, "best")
        self.assertEqual(ping_monitor.LatencyChart.MAX_HOSTS, 15)

        self.window._run_id = 301
        self.window.is_monitoring = True

        # 1 localhost at 0.0ms + 19 healthy Connected hosts (1..19 ms)
        self.window.host_data["127.0.0.1"] = create_host_record("127.0.0.1", 60)
        self.window._handle_probe_result(301, "127.0.0.1", ProbeResult("Connected", 0.0))
        self.window._handle_probe_result(301, "127.0.0.1", ProbeResult("Connected", 0.0))

        for i in range(1, 20):
            h = f"good-{i:02d}.example"
            self.window.host_data[h] = create_host_record(h, 60)
            self.window._handle_probe_result(301, h, ProbeResult("Connected", float(i)))
            self.window._handle_probe_result(301, h, ProbeResult("Connected", float(i)))

        # 4 lossy hosts (fast 0.4ms when up, but 50% packet loss -> worse than 0% loss!)
        for i in range(1, 5):
            h = f"lossy-{i:02d}.example"
            self.window.host_data[h] = create_host_record(h, 60)
            self.window._handle_probe_result(301, h, ProbeResult("No ICMP Reply"))
            self.window._handle_probe_result(301, h, ProbeResult("Connected", 0.4))

        # 4 completely down hosts (100% loss)
        for i in range(1, 5):
            h = f"down-{i:02d}.example"
            self.window.host_data[h] = create_host_record(h, 60)
            self.window._handle_probe_result(301, h, ProbeResult("No ICMP Reply"))
            self.window._handle_probe_result(301, h, ProbeResult("No ICMP Reply"))

        self.window.refresh_dashboard()
        self.application.processEvents()

        # Best 15: localhost (0.0ms) + good-01..good-14 (15 total, zero lossy or down hosts!)
        best_keys = list(self.window.chart.history.keys())
        self.assertEqual(len(best_keys), 15)
        expected_best = ["127.0.0.1"] + [f"good-{i:02d}.example" for i in range(1, 15)]
        self.assertEqual(best_keys, expected_best)

        # Worst 15: 4 down (100% loss) + 4 lossy (50% loss) + 7 slowest Connected (good-19..good-13)
        self.window.chart_worst_btn.click()
        self.application.processEvents()
        worst_keys = list(self.window.chart.history.keys())
        self.assertEqual(len(worst_keys), 15)
        self.assertEqual(set(worst_keys[:4]), {f"down-{i:02d}.example" for i in range(1, 5)})
        self.assertEqual(set(worst_keys[4:8]), {f"lossy-{i:02d}.example" for i in range(1, 5)})
        self.assertEqual(worst_keys[8:], [f"good-{i:02d}.example" for i in range(19, 12, -1)])

    def test_selected_mode_multi_click_and_checkbox_interaction(self):
        from PySide6.QtCore import QPoint
        from PySide6.QtTest import QTest
        from core import create_host_record

        self.window.resize(1280, 820)
        self.window.show()
        self.window._run_id = 302
        self.window.is_monitoring = True
        hosts = [f"node-{i}.example" for i in range(6)]
        for idx, h in enumerate(hosts):
            self.window.host_data[h] = create_host_record(h, 60)
            self.window._handle_probe_result(302, h, ProbeResult("Connected", 10.0 + idx * 5.0))
        self.window.refresh_dashboard()
        self.application.processEvents()

        # Switch to Selected with 0 selected hosts -> empty history + clear instructional render
        self.window.chart_sel_btn.click()
        self.application.processEvents()
        self.assertEqual(self.window._chart_mode, "selected")
        self.assertEqual(len(self.window.chart.history), 0)
        self.assertEqual(self.window.chart_sel_btn.text(), "Selected")
        self.assertFalse(self.window.chart_clear_sel_btn.isVisible())
        self.assertFalse(self.window.chart.grab().isNull())

        # Plain mouse clicks on Row 0, Row 2, Row 4 text (without Ctrl) select all 3 hosts!
        vp = self.window.table.viewport()
        for row_idx in (0, 2, 4):
            rect = self.window.table.visualItemRect(self.window.table.item(row_idx, 0))
            QTest.mouseClick(vp, Qt.LeftButton, Qt.NoModifier, QPoint(rect.left() + 90, rect.center().y()))
            self.application.processEvents()

        self.assertEqual(self.window.chart_sel_btn.text(), "Selected (3)")
        self.assertTrue(self.window.chart_clear_sel_btn.isVisible())
        self.assertEqual(set(self.window.chart.history.keys()), {"node-0.example", "node-2.example", "node-4.example"})
        for r_checked in (0, 2, 4):
            self.assertEqual(self.window.table.item(r_checked, 0).checkState(), Qt.Checked)

        # Click checkbox area on Row 1 -> adds node-1.example (4 traces)
        rect1 = self.window.table.visualItemRect(self.window.table.item(1, 0))
        QTest.mouseClick(vp, Qt.LeftButton, Qt.NoModifier, QPoint(rect1.left() + 10, rect1.center().y()))
        self.application.processEvents()
        self.assertEqual(self.window.chart_sel_btn.text(), "Selected (4)")
        self.assertEqual(
            set(self.window.chart.history.keys()),
            {"node-0.example", "node-1.example", "node-2.example", "node-4.example"},
        )

        # Plain click Row 2 text again -> toggles node-2.example OFF (back to 3 traces)
        rect2 = self.window.table.visualItemRect(self.window.table.item(2, 0))
        QTest.mouseClick(vp, Qt.LeftButton, Qt.NoModifier, QPoint(rect2.left() + 90, rect2.center().y()))
        self.application.processEvents()
        self.assertEqual(self.window.chart_sel_btn.text(), "Selected (3)")
        self.assertNotIn("node-2.example", self.window.chart.history)
        self.assertEqual(self.window.table.item(2, 0).checkState(), Qt.Unchecked)

        # Clicking a host in the chart legend spotlights it without wiping out the 3-host selection
        self.window._on_chart_host_clicked("node-4.example")
        self.application.processEvents()
        self.assertEqual(self.window.inspector_panel.host_label.text(), "node-4.example")
        self.assertEqual(len(self.window.chart.history), 3)
        self.assertFalse(self.window.chart.grab().isNull())

        # Clear button resets all checkboxes, row highlights, and Selected traces
        self.window.chart_clear_sel_btn.click()
        self.application.processEvents()
        self.assertEqual(self.window.chart_sel_btn.text(), "Selected")
        self.assertFalse(self.window.chart_clear_sel_btn.isVisible())
        self.assertEqual(len(self.window.chart.history), 0)
        for r in range(self.window.table.rowCount()):
            self.assertEqual(self.window.table.item(r, 0).checkState(), Qt.Unchecked)

    def test_multi_selection_persists_across_filters_sorts_mode_switches_and_dns_retirement(self):
        from core import create_host_record

        self.window._run_id = 303
        self.window.is_monitoring = True
        for h, lat in (
            ("alpha.example", 12.0),
            ("bravo.example", 44.0),
            ("charlie.example", 95.0),
            ("delta.example", 22.0),
        ):
            self.window.host_data[h] = create_host_record(h, 60)
            self.window._handle_probe_result(303, h, ProbeResult("Connected", lat))
        self.window.refresh_dashboard()

        # Check alpha & charlie while in Best 15 mode
        self.window._host_items["alpha.example"].setCheckState(Qt.Checked)
        self.window._host_items["charlie.example"].setCheckState(Qt.Checked)
        self.application.processEvents()
        self.assertEqual(self.window.chart_sel_btn.text(), "Selected (2)")

        # Filter table to only show "delta", hiding alpha & charlie, then check delta
        self.window.search_box.setText("delta")
        self.application.processEvents()
        self.assertTrue(self.window.table.isRowHidden(self.window._host_items["alpha.example"].row()))
        self.window._host_items["delta.example"].setCheckState(Qt.Checked)
        self.application.processEvents()
        self.assertEqual(self.window.chart_sel_btn.text(), "Selected (3)")

        # Clear search filter, switch to Selected mode, and sort by Latency column
        self.window.search_box.clear()
        self.window.chart_sel_btn.click()
        self.window.on_table_header_clicked(3)
        self.window.refresh_dashboard()
        self.application.processEvents()
        self.assertEqual(
            set(self.window.chart.history.keys()),
            {"alpha.example", "charlie.example", "delta.example"},
        )

        # Bounce Best 15 -> Worst 15 -> Selected (3): selection stays intact
        self.window.chart_best_btn.click()
        self.window.chart_worst_btn.click()
        self.window.chart_sel_btn.click()
        self.application.processEvents()
        self.assertEqual(
            set(self.window.chart.history.keys()),
            {"alpha.example", "charlie.example", "delta.example"},
        )

        # If charlie hits DNS Error, it is retired from table, pinned selection, and chart
        self.window._handle_probe_result(
            303, "charlie.example", ProbeResult("DNS Error", error="NXDOMAIN", packet_sent=False)
        )
        self.window.refresh_dashboard()
        self.application.processEvents()
        self.assertEqual(self.window.chart_sel_btn.text(), "Selected (2)")
        self.assertEqual(set(self.window.chart.history.keys()), {"alpha.example", "delta.example"})

    def test_legend_15_fit_wheel_scroll_cap_and_security_config_guards(self):
        from PySide6.QtCore import QPointF
        from PySide6.QtGui import QWheelEvent
        from core import create_host_record

        # 1. Verify all 15 hosts fit in legend without truncation at standard 360px chart height
        standalone_chart = ping_monitor.LatencyChart()
        standalone_chart.resize(740, 360)
        fifteen = {
            f"h-{i:02d}.example": {"latencies": [5.0 + i, 6.0 + i]}
            for i in range(15)
        }
        standalone_chart.set_mode("best", "BEST 15")
        standalone_chart.set_data(fifteen, 60, total_candidates=120, max_hosts=15)
        self.assertFalse(standalone_chart.grab().isNull())
        self.assertEqual(len(standalone_chart._legend_hit_rects), 15)
        standalone_chart.close()

        # 2. Stress test 60 selected hosts -> capped at MAX_SELECTED_HOSTS (50) + scrollable legend
        chart = self.window.chart
        self.window.resize(1400, 920)
        self.window.show()
        self.window._run_id = 304
        self.window.is_monitoring = True
        for i in range(60):
            h = f"bulk-{i:02d}.example"
            self.window.host_data[h] = create_host_record(h, 60)
            self.window._handle_probe_result(304, h, ProbeResult("Connected", 10.0 + i))
        self.window._set_rows_pinned([f"bulk-{i:02d}.example" for i in range(60)], True)
        self.window.chart_sel_btn.click()
        self.application.processEvents()
        self.assertEqual(len(chart.history), ping_monitor.LatencyChart.MAX_SELECTED_HOSTS)
        self.assertFalse(chart.grab().isNull())
        self.application.processEvents()

        leg_center = chart._legend_rect.center()
        wheel_down = QWheelEvent(
            leg_center,
            chart.mapToGlobal(leg_center.toPoint()),
            QPointF(0, 0).toPoint(),
            QPointF(0, -120).toPoint(),
            Qt.NoButton,
            Qt.NoModifier,
            Qt.NoScrollPhase,
            False,
        )
        chart.wheelEvent(wheel_down)
        self.assertGreater(chart._legend_scroll_offset, 0)

        # 3. Minimum window width check: chart_bar buttons do not overlap when Selected (60) + Clear visible
        self.window.resize(self.window.minimumSize())
        self.window.show()
        self.application.processEvents()
        self.assertLessEqual(
            self.window.chart_clear_sel_btn.geometry().right(),
            self.window.p95_toggle_btn.geometry().left(),
        )

        # 4. Config legacy migration ("all" -> "best") and strict untrusted value rejection
        Path(self.window.CONFIG_FILE).write_text('{"chart_mode": "all"}', encoding="utf-8")
        self.window.config_warning = None
        self.window.load_config()
        self.assertIsNone(self.window.config_warning)
        self.assertEqual(self.window._chart_mode, "best")

        Path(self.window.CONFIG_FILE).write_text('{"chart_mode": "best"}', encoding="utf-8")
        self.window.load_config()
        self.assertIsNone(self.window.config_warning)
        self.assertEqual(self.window._chart_mode, "best")

        Path(self.window.CONFIG_FILE).write_text('{"chart_mode": "<script>evil</script>"}', encoding="utf-8")
        self.window.load_config()
        self.assertIn("chart_mode", self.window.config_warning)

        # 5. Path traversal characters in icon color helpers are strictly stripped
        url_arrow = ping_monitor._arrow_icon_url("../../etc/passwd", "../../ff00aa")
        url_check = ping_monitor._check_icon_url("../../ffffff")
        self.assertNotIn("..", Path(url_arrow).name)
        self.assertNotIn("..", Path(url_check).name)

    def test_audit_regression_fixes(self):
        from core import create_host_record

        # 1. HostDetailDialog.done() stops its live refresh timer
        dlg = ping_monitor.HostDetailDialog("8.8.8.8", create_host_record("8.8.8.8"), dark=True)
        self.assertTrue(dlg._refresh_timer.isActive())
        dlg.accept()
        self.assertFalse(dlg._refresh_timer.isActive())

        # 2. clear_history() wipes _event_log and events_table
        self.window.host_data["8.8.8.8"] = create_host_record("8.8.8.8")
        self.window._record_event("ERR", "8.8.8.8", "Down")
        self.window._rebuild_events_table()
        self.assertGreater(self.window.events_table.rowCount(), 0)
        self.window._confirm = lambda *args: True
        self.window.clear_history()
        self.assertEqual(len(self.window._event_log), 0)
        self.assertEqual(self.window.events_table.rowCount(), 0)
        self.assertIn("Events (0)", self.window.right_tabs.tabText(2))

        # 3. toggle_lower_panel() collapses and expands lower splitter
        self.window.show()
        self.application.processEvents()
        self.window.toggle_lower_btn.click()
        self.assertTrue(self.window._lower_collapsed)
        self.assertFalse(self.window.lower_splitter.isVisible())
        self.window.toggle_lower_btn.click()
        self.assertFalse(self.window._lower_collapsed)
        self.assertTrue(self.window.lower_splitter.isVisible())

        # 4. DNSIssuesDialog.export_issues() writes atomically with no leftover .tmp files
        dns_out = Path(self.temporary_directory.name) / "dns_export.csv"
        dns_dlg = ping_monitor.DNSIssuesDialog(
            [("bad.invalid", {"last_error": "=cmd", "last_dns_error_time": "2026-12-31 12:00:00"})],
            dark=True,
        )
        with patch.object(ping_monitor.QFileDialog, "getSaveFileName", return_value=(str(dns_out), "CSV Files (*.csv)")):
            dns_dlg.export_issues()
        self.assertTrue(dns_out.exists())
        self.assertEqual(list(Path(self.temporary_directory.name).glob("*.tmp")), [])
        self.assertIn("'=cmd", dns_out.read_text(encoding="utf-8-sig"))
        dns_dlg.close()


if __name__ == "__main__":
    unittest.main()



