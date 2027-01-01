"""Modal inspection dialogs (HostDetailDialog, DNSIssuesDialog) for ping_monitor."""

from __future__ import annotations

import csv
import os
import tempfile
import time
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QDialog, QFileDialog, QFrame,
    QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMessageBox,
    QPushButton, QTableWidget, QTextEdit, QVBoxLayout, QWidget,
)

from core import (
    compute_host_stats,
    get_dns_detected_time,
    sanitize_csv_cell as _sanitize_csv_cell,
)
from probes import calculate_percentile, calculate_rfc3550_jitter
from ui_widgets import (
    SortableTableWidgetItem,
    _make_vector_icon,
    _theme_tokens,
)



# ---------------------------------------------------------------------------
# Host Detail Dialog
# ---------------------------------------------------------------------------
class HostDetailDialog(QDialog):
    def __init__(self, host: str, data: dict, dark: bool = True, parent: QWidget | None = None):
        super().__init__(parent)
        self.host = host
        self.data = data
        self._dark = dark
        self.setWindowTitle(f"Host Inspection — {host}")
        self.resize(680, 560)
        self._build_ui()
        self._apply_style()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(14)

        # Header Row with Target and Status Capsule
        header_row = QHBoxLayout()
        header_row.setSpacing(10)

        target_badge = QLabel("TARGET")
        target_badge.setObjectName("badgeLabel")
        target_badge.setTextFormat(Qt.PlainText)
        header_row.addWidget(target_badge)

        header = QLabel(self.host)
        header.setTextFormat(Qt.PlainText)
        header.setObjectName("detailTitle")
        header_row.addWidget(header, 1)

        raw_status = self.data.get("last_status")
        status = raw_status if raw_status else "Queued"
        self.status_pill = QLabel()
        self.status_pill.setTextFormat(Qt.PlainText)
        self._last_pill_state = None
        self._update_status_pill(status)
        header_row.addWidget(self.status_pill)
        layout.addLayout(header_row)

        # Metric Stats Cards (3x4 Grid with clean elevated containers)
        stats_frame = QFrame()
        stats_frame.setObjectName("detailStatsFrame")
        stats_layout = QGridLayout(stats_frame)
        stats_layout.setContentsMargins(12, 12, 12, 12)
        stats_layout.setSpacing(10)

        stats = self._compute_stats_list()

        self._stat_val_labels = {}
        for i, (label, value) in enumerate(stats):
            row, col = i // 4, i % 4
            cell = QFrame()
            cell.setObjectName("detailStatCell")
            cell_layout = QVBoxLayout(cell)
            cell_layout.setContentsMargins(10, 8, 10, 8)
            cell_layout.setSpacing(3)

            lbl = QLabel(label.upper())
            lbl.setTextFormat(Qt.PlainText)
            lbl.setObjectName("detailStatLabel")

            val = QLabel(str(value))
            val.setTextFormat(Qt.PlainText)
            val.setObjectName("detailStatValue")
            self._stat_val_labels[label] = val

            cell_layout.addWidget(lbl)
            cell_layout.addWidget(val)
            stats_layout.addWidget(cell, row, col)

        layout.addWidget(stats_frame)

        has_down = bool(self.data.get("last_down_time") and self.data.get("last_down_time") != "-")
        last_up = self.data.get("last_up_time", "-")
        self.down_banner = QFrame()
        self.down_banner.setObjectName("detailDownBanner")
        down_layout = QHBoxLayout(self.down_banner)
        down_layout.setContentsMargins(12, 8, 12, 8)
        down_layout.setSpacing(8)
        t_init = _theme_tokens(self._dark)
        self.down_icon_lbl = QLabel()
        self.down_icon_lbl.setPixmap(_make_vector_icon("warning", t_init["status_err"], 15).pixmap(15, 15))
        self.down_icon_lbl.setFixedSize(16, 16)
        down_layout.addWidget(self.down_icon_lbl)
        up_suffix = f"   •   Last Up: {last_up}" if last_up and last_up != "-" else ""
        self.down_lbl = QLabel(
            f"Last Down Event Recorded: {self.data.get('last_down_time', '-')}{up_suffix}"
        )
        self.down_lbl.setTextFormat(Qt.PlainText)
        self.down_lbl.setObjectName("detailDownLabel")
        down_layout.addWidget(self.down_lbl, 1)
        self.down_banner.setVisible(has_down)
        layout.addWidget(self.down_banner)

        timeline_title = QLabel("TELEMETRY LOG STREAM (LAST 50 PROBES):")
        timeline_title.setTextFormat(Qt.PlainText)
        timeline_title.setObjectName("sectionCaption")
        layout.addWidget(timeline_title)

        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setMaximumHeight(210)
        logs = self.data.get("timeline_stats", [])
        self.log_text.setText("\n".join(logs[-50:]) if logs else "No timeline logs available.")
        layout.addWidget(self.log_text)

        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        close_btn = QPushButton("Close")
        close_btn.setObjectName("secondaryBtn")
        close_btn.setCursor(Qt.PointingHandCursor)
        close_btn.setFixedHeight(34)
        close_btn.setMinimumWidth(100)
        close_btn.clicked.connect(self.accept)
        btn_layout.addWidget(close_btn)
        layout.addLayout(btn_layout)

        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(1000)
        self._refresh_timer.timeout.connect(self._refresh_live_data)
        self._refresh_timer.start()

    def _update_status_pill(self, status: str):
        pill_state = (status, self._dark)
        if self._last_pill_state == pill_state:
            return
        self._last_pill_state = pill_state
        t = _theme_tokens(self._dark)
        if status == "Connected":
            status_color = t["status_ok"]
            status_bg = "rgba(52, 211, 153, 0.14)" if self._dark else "#dcfce7"
            status_border = "rgba(52, 211, 153, 0.40)" if self._dark else "#86efac"
        elif status in ("Queued", "Idle"):
            status_color = t["text_muted"]
            status_bg = "rgba(155, 161, 171, 0.14)" if self._dark else "#f1f5f9"
            status_border = "rgba(155, 161, 171, 0.35)" if self._dark else "#cbd5e1"
        elif status in ("No ICMP Reply", "DNS Error"):
            status_color = t["status_warn"]
            status_bg = "rgba(251, 191, 36, 0.14)" if self._dark else "#fef3c7"
            status_border = "rgba(251, 191, 36, 0.40)" if self._dark else "#f59e0b"
        else:
            status_color = t["status_err"]
            status_bg = "rgba(251, 113, 133, 0.14)" if self._dark else "#ffe4e6"
            status_border = "rgba(251, 113, 133, 0.40)" if self._dark else "#fda4af"

        self.status_pill.setText(f"● {status}")
        self.status_pill.setStyleSheet(
            f"background: {status_bg}; color: {status_color}; border: 1px solid {status_border}; "
            "border-radius: 6px; font-weight: 700; font-size: 11px; padding: 4px 12px; "
            'font-family: "Segoe UI", system-ui, sans-serif;'
        )

    def _compute_stats_list(self) -> list[tuple[str, object]]:
        sent, received, loss_pct, min_lat, max_lat, avg_lat = compute_host_stats(self.data)
        valid_latencies = [l for l in self.data.get("latencies", []) if l is not None and l >= 0]
        if min_lat is None and valid_latencies:
            min_lat = min(valid_latencies)
            max_lat = max(valid_latencies)
            avg_lat = sum(valid_latencies) / len(valid_latencies)
        stats: list[tuple[str, object]] = [
            ("Packets Sent", sent),
            ("Packets Received", received),
            ("Packet Loss", f"{loss_pct}%" if loss_pct is not None else "n/a"),
            ("Recent Samples", len(valid_latencies)),
        ]
        if min_lat is not None:
            rfc_jitter = calculate_rfc3550_jitter(valid_latencies)
            p95_val = calculate_percentile(valid_latencies, 95.0)
            p99_val = calculate_percentile(valid_latencies, 99.0)
            stats.extend([
                ("Min Latency", f"{min_lat:.2f} ms"),
                ("Max Latency", f"{max_lat:.2f} ms"),
                ("Avg Latency", f"{avg_lat:.2f} ms"),
                ("RFC Jitter", f"{rfc_jitter:.2f} ms"),
                ("P95 Latency", f"{p95_val:.2f} ms"),
                ("P99 Latency", f"{p99_val:.2f} ms"),
            ])
        else:
            stats.extend([
                ("Min Latency", "—"),
                ("Max Latency", "—"),
                ("Avg Latency", "—"),
                ("RFC Jitter", "—"),
                ("P95 Latency", "—"),
                ("P99 Latency", "—"),
            ])
        stats.extend([
            ("Down Events", self.data.get("down_events", 0)),
            ("Max Fail Streak", self.data.get("max_consecutive_fails", self.data.get("consecutive_fails", 0))),
        ])
        return stats

    def _refresh_live_data(self):
        parent = self.parent()
        if not parent or not hasattr(parent, "host_data"):
            return
        live = parent.host_data.get(self.host)
        if not live:
            return
        self.data = live
        raw_status = self.data.get("last_status")
        status = raw_status if raw_status else "Queued"
        self._update_status_pill(status)

        for k, v in self._compute_stats_list():
            if k in self._stat_val_labels:
                self._stat_val_labels[k].setText(str(v))

        has_down = bool(self.data.get("last_down_time") and self.data.get("last_down_time") != "-")
        if self.down_banner is not None:
            self.down_banner.setVisible(has_down)
            if has_down and self.down_lbl is not None:
                last_up = self.data.get("last_up_time", "-")
                up_suffix = f"   •   Last Up: {last_up}" if last_up and last_up != "-" else ""
                self.down_lbl.setText(f"Last Down Event Recorded: {self.data['last_down_time']}{up_suffix}")

        logs = self.data.get("timeline_stats", [])
        new_text = "\n".join(logs[-50:]) if logs else "No timeline logs available."
        if self.log_text.toPlainText() != new_text:
            self.log_text.setText(new_text)
            self.log_text.verticalScrollBar().setValue(self.log_text.verticalScrollBar().maximum())

    def done(self, result):
        if hasattr(self, "_refresh_timer"):
            self._refresh_timer.stop()
        self.deleteLater()
        super().done(result)

    def closeEvent(self, event):
        if hasattr(self, "_refresh_timer"):
            self._refresh_timer.stop()
        super().closeEvent(event)

    def _apply_style(self):
        dark = self._dark
        t = _theme_tokens(dark)
        self.setStyleSheet(f"""
            QDialog {{
                background-color: {t["bg_main"]};
                color: {t["text_main"]};
                font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
            }}
            QLabel#badgeLabel {{
                background-color: {"rgba(94, 106, 210, 0.18)" if dark else "#e0e7ff"};
                color: {"#a5b4fc" if dark else "#3730a3"};
                border: 1px solid {"rgba(124, 135, 242, 0.40)" if dark else "#a5b4fc"};
                border-radius: 5px;
                padding: 3px 8px;
                font-size: 11px;
                font-weight: 700;
                letter-spacing: 0.6px;
            }}
            QLabel#detailTitle {{
                font-size: 16px;
                font-weight: 700;
                letter-spacing: -0.02em;
                color: {t["text_main"]};
                font-family: "Consolas", monospace;
                background: transparent;
            }}
            QFrame#detailStatsFrame {{
                background-color: {t["bg_card"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 10px;
            }}
            QFrame#detailStatCell {{
                background-color: {t["bg_elevated"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 7px;
            }}
            QLabel#detailStatLabel {{
                color: {t["text_caption"]};
                font-size: 11px;
                font-weight: 600;
                letter-spacing: 0.4px;
                background: transparent;
            }}
            QLabel#detailStatValue {{
                color: {t["text_main"]};
                font-weight: 700;
                font-size: 14px;
                font-family: "Consolas", monospace;
                background: transparent;
            }}
            QFrame#detailDownBanner {{
                background-color: {"rgba(251, 113, 133, 0.12)" if dark else "#ffe4e6"};
                border: 1px solid {"rgba(251, 113, 133, 0.38)" if dark else "#fda4af"};
                border-radius: 7px;
            }}
            QLabel#detailDownLabel {{
                color: {t["status_err"]};
                font-size: 12px;
                font-weight: 600;
                background: transparent;
            }}
            QLabel#sectionCaption {{
                color: {t["text_caption"]};
                font-size: 11px;
                font-weight: 700;
                letter-spacing: 0.5px;
                text-transform: uppercase;
                background: transparent;
            }}
            QTextEdit {{
                background-color: {t["log_bg"]};
                color: {t["log_fg"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 7px;
                padding: 12px;
                font-family: "Consolas", monospace;
                font-size: 12px;
                line-height: 1.4;
            }}
            QTextEdit:focus {{
                border: 2px solid {t["border_focus"]};
            }}
            QPushButton#secondaryBtn {{
                background-color: {t["bg_elevated"]};
                color: {t["text_main"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 7px;
                font-weight: 600;
                font-size: 12px;
                padding: 7px 18px;
            }}
            QPushButton#secondaryBtn:hover {{
                background-color: {t["bg_hover"]};
                border-color: {t["border_highlight"]};
            }}
            QPushButton#secondaryBtn:pressed {{
                background-color: {t["bg_pressed"]};
            }}
            QPushButton#secondaryBtn:focus {{
                border: 2px solid {t["border_focus"]};
            }}
        """)


# ---------------------------------------------------------------------------
# DNS Issues Dialog
# ---------------------------------------------------------------------------
class DNSIssuesDialog(QDialog):
    """Inspector modal for hostnames that failed DNS resolution and were retired from probing."""

    def __init__(
        self,
        dns_issues: list[tuple[str, dict]],
        dark: bool = True,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.dns_issues = list(dns_issues)
        self._dark = dark
        self.setWindowTitle("DNS Resolution Issues")
        self.resize(760, 480)
        self.setMinimumSize(600, 360)
        self._build_ui()
        self._apply_style()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        # Header section
        header_row = QHBoxLayout()
        header_row.setSpacing(10)

        badge = QLabel("DNS FAILURES")
        badge.setObjectName("badgeLabel")
        header_row.addWidget(badge)

        title = QLabel("Unresolved Hostnames")
        title.setObjectName("dnsDialogTitle")
        header_row.addWidget(title)
        header_row.addStretch()

        self.counter_label = QLabel(
            f"Total: {len(self.dns_issues)} host{'s' if len(self.dns_issues) != 1 else ''}"
        )
        self.counter_label.setObjectName("counterLabel")
        header_row.addWidget(self.counter_label)
        layout.addLayout(header_row)

        desc = QLabel(
            "The following target hostnames could not be resolved to an IP address. "
            "To conserve resources and avoid high-frequency lookup thrashing, they have been "
            "retired from the active probing queue and excluded from the Live Telemetry Chart."
        )
        desc.setWordWrap(True)
        desc.setObjectName("dnsDialogSubtitle")
        layout.addWidget(desc)

        # Search / filter toolbar
        search_row = QHBoxLayout()
        search_row.setSpacing(8)
        filter_lbl = QLabel("Filter:")
        filter_lbl.setObjectName("mutedLabel")
        search_row.addWidget(filter_lbl)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Filter hostnames or error messages...")
        self.search_box.setClearButtonEnabled(True)
        self.search_box.textChanged.connect(self._filter_table)
        search_row.addWidget(self.search_box)
        layout.addLayout(search_row)

        # Issues Table
        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels([
            "Target Hostname",
            "Status",
            "Error Details",
            "Detected At",
        ])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(True)

        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.Interactive)
        header.setStretchLastSection(True)
        for col_idx, width in enumerate((200, 110, 260, 150)):
            self.table.setColumnWidth(col_idx, width)

        self._populate_table()
        layout.addWidget(self.table, 1)

        # Footer Actions
        footer = QHBoxLayout()
        footer.setSpacing(10)

        self.feedback_label = QLabel("")
        self.feedback_label.setObjectName("feedbackLabel")
        footer.addWidget(self.feedback_label)
        footer.addStretch()

        self.copy_btn = QPushButton("Copy Hostnames")
        self.copy_btn.setObjectName("secondaryBtn")
        self.copy_btn.setCursor(Qt.PointingHandCursor)
        self.copy_btn.setToolTip("Copy hostnames to clipboard (selected or all filtered)")
        self.copy_btn.clicked.connect(self.copy_hostnames)
        footer.addWidget(self.copy_btn)

        self.export_btn = QPushButton("Export List...")
        self.export_btn.setObjectName("secondaryBtn")
        self.export_btn.setCursor(Qt.PointingHandCursor)
        self.export_btn.setToolTip("Save unresolved hostnames report to CSV or TXT")
        self.export_btn.clicked.connect(self.export_issues)
        footer.addWidget(self.export_btn)

        self.close_btn = QPushButton("Close")
        self.close_btn.setObjectName("primaryActionBtn")
        self.close_btn.setCursor(Qt.PointingHandCursor)
        self.close_btn.clicked.connect(self.accept)
        footer.addWidget(self.close_btn)

        layout.addLayout(footer)
        self.search_box.setFocus()

    def _populate_table(self):
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        dark = self._dark
        t = _theme_tokens(dark)
        text_color = QColor(t["text_main"])
        mono_font = QFont("Consolas", 10)
        mono_font.setStyleHint(QFont.Monospace)

        for host, data in self.dns_issues:
            row = self.table.rowCount()
            self.table.insertRow(row)

            err_text = data.get("last_error") or "Name lookup failed"
            timestamp = get_dns_detected_time(data)
            if not timestamp or timestamp == "-":
                timestamp = data.get("last_failed") or "-"

            col_host = SortableTableWidgetItem(host)
            col_host.setForeground(text_color)
            col_host.setFont(mono_font)
            col_host.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            self.table.setItem(row, 0, col_host)

            col_status = SortableTableWidgetItem("DNS Error")
            col_status.setForeground(QColor(t["status_warn"]))
            col_status.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            self.table.setItem(row, 1, col_status)

            col_err = SortableTableWidgetItem(err_text)
            col_err.setForeground(QColor(t["text_muted"]))
            col_err.setToolTip(err_text)
            col_err.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            self.table.setItem(row, 2, col_err)

            col_time = SortableTableWidgetItem(str(timestamp))
            col_time.setForeground(text_color)
            col_time.setFont(mono_font)
            col_time.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table.setItem(row, 3, col_time)

        self.table.setSortingEnabled(True)

    def _filter_table(self, query: str):
        query = query.strip().lower()
        visible_count = 0
        for row in range(self.table.rowCount()):
            host_item = self.table.item(row, 0)
            err_item = self.table.item(row, 2)
            matches = True
            if query:
                host_str = host_item.text().lower() if host_item else ""
                err_str = err_item.text().lower() if err_item else ""
                matches = query in host_str or query in err_str
            self.table.setRowHidden(row, not matches)
            if matches:
                visible_count += 1
        total = len(self.dns_issues)
        if query:
            self.counter_label.setText(f"Showing {visible_count} of {total} failed hosts")
        else:
            self.counter_label.setText(f"Total: {total} host{'s' if total != 1 else ''}")

    def copy_hostnames(self):
        selected_indexes = self.table.selectionModel().selectedRows()
        if selected_indexes:
            hosts = [
                self.table.item(idx.row(), 0).text()
                for idx in selected_indexes
                if self.table.item(idx.row(), 0)
            ]
            desc = f"{len(hosts)} selected hostname{'s' if len(hosts) != 1 else ''}"
        else:
            hosts = []
            for row in range(self.table.rowCount()):
                if not self.table.isRowHidden(row):
                    item = self.table.item(row, 0)
                    if item:
                        hosts.append(item.text())
            desc = f"{len(hosts)} hostname{'s' if len(hosts) != 1 else ''}"

        t = _theme_tokens(self._dark)
        if not hosts:
            self.feedback_label.setText("No hostnames to copy.")
            self.feedback_label.setStyleSheet(f"color: {t['text_muted']}; font-size: 11px;")
            return

        text = "\n".join(hosts)
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(text)
            self.feedback_label.setText(f"✓ Copied {desc} to clipboard")
            self.feedback_label.setStyleSheet(f"color: {t['status_ok']}; font-weight: 600; font-size: 11px;")
            QTimer.singleShot(4000, self, lambda: self.feedback_label.setText(""))

    def export_issues(self):
        if not self.dns_issues:
            QMessageBox.information(self, "Export", "No DNS issues to export.")
            return
        default_name = f"dns_issues_{time.strftime('%Y%m%d_%H%M%S')}.csv"
        path, sel_filter = QFileDialog.getSaveFileName(
            self,
            "Export DNS Issues",
            default_name,
            "CSV Files (*.csv);;Text Files (*.txt);;All Files (*)",
        )
        if not path:
            return
        try:
            is_csv = path.lower().endswith(".csv") or ("CSV" in sel_filter and not path.lower().endswith(".txt"))
            if is_csv and not path.lower().endswith(".csv"):
                path += ".csv"
            elif not is_csv and not path.lower().endswith(".txt"):
                path += ".txt"
            visible_rows = [
                row for row in range(self.table.rowCount()) if not self.table.isRowHidden(row)
            ]
            out_path = Path(path)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    "w",
                    newline="" if is_csv else None,
                    encoding="utf-8-sig" if is_csv else "utf-8",
                    dir=out_path.parent,
                    prefix=f".{out_path.name}.",
                    suffix=".tmp",
                    delete=False,
                ) as f:
                    tmp_path = Path(f.name)
                    if is_csv:
                        writer = csv.writer(f)
                        writer.writerow([
                            "Target Hostname",
                            "Status",
                            "Error Details",
                            "Detected Timestamp",
                        ])
                        for row in visible_rows:
                            writer.writerow([
                                _sanitize_csv_cell(self.table.item(row, 0).text() if self.table.item(row, 0) else ""),
                                _sanitize_csv_cell(self.table.item(row, 1).text() if self.table.item(row, 1) else ""),
                                _sanitize_csv_cell(self.table.item(row, 2).text() if self.table.item(row, 2) else ""),
                                _sanitize_csv_cell(self.table.item(row, 3).text() if self.table.item(row, 3) else ""),
                            ])
                    else:
                        f.write(
                            f"# DNS Resolution Failures Report — {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
                        )
                        f.write(
                            f"# Unresolved targets exported: {len(visible_rows)} (of {len(self.dns_issues)} total)\n\n"
                        )
                        f.write(
                            f"{'Target Hostname':<30} | {'Status':<12} | {'Detected At':<20} | {'Error Details'}\n"
                        )
                        f.write("-" * 95 + "\n")
                        for row in visible_rows:
                            host = self.table.item(row, 0).text() if self.table.item(row, 0) else ""
                            st = self.table.item(row, 1).text() if self.table.item(row, 1) else ""
                            err = self.table.item(row, 2).text() if self.table.item(row, 2) else ""
                            ts = self.table.item(row, 3).text() if self.table.item(row, 3) else ""
                            f.write(f"{host:<30} | {st:<12} | {ts:<20} | {err}\n")
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, out_path)
                tmp_path = None
            finally:
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)
            t = _theme_tokens(self._dark)
            self.feedback_label.setText(f"✓ Exported to {Path(path).name}")
            self.feedback_label.setStyleSheet(f"color: {t['status_ok']}; font-weight: 600; font-size: 11px;")
            QTimer.singleShot(4000, self, lambda: self.feedback_label.setText(""))
        except Exception as exc:
            QMessageBox.critical(self, "Export Error", f"Failed to export DNS issues:\n{exc}")

    def _apply_style(self):
        dark = self._dark
        t = _theme_tokens(dark)

        self.setStyleSheet(f"""
            QDialog {{
                background-color: {t["bg_main"]};
                color: {t["text_main"]};
                font-family: "Segoe UI", system-ui, sans-serif;
            }}
            QLabel#badgeLabel {{
                background-color: {"rgba(251, 191, 36, 0.14)" if dark else "#fef3c7"};
                color: {t["status_warn"]};
                border: 1px solid {"rgba(251, 191, 36, 0.40)" if dark else "#f59e0b"};
                border-radius: 5px;
                padding: 2px 8px;
                font-size: 11px;
                font-weight: 700;
                letter-spacing: 0.5px;
            }}
            QLabel#dnsDialogTitle {{
                font-size: 16px;
                font-weight: 600;
                letter-spacing: -0.02em;
                color: {t["text_main"]};
            }}
            QLabel#dnsDialogSubtitle {{
                color: {t["text_muted"]};
                font-size: 12px;
                line-height: 1.4;
            }}
            QLabel#counterLabel, QLabel#mutedLabel, QLabel#feedbackLabel {{
                color: {t["text_muted"]};
                font-size: 12px;
                font-weight: 500;
            }}
            QLineEdit {{
                background-color: {t["bg_card"]};
                color: {t["text_main"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 7px;
                padding: 6px 10px;
                font-size: 12px;
            }}
            QLineEdit:focus {{
                border: 2px solid {t["border_focus"]};
            }}
            QTableWidget {{
                background-color: {t["bg_table"]};
                alternate-background-color: {t["bg_table_alt"]};
                color: {t["text_main"]};
                selection-background-color: {t["row_selected"]};
                selection-color: {t["text_main"]};
                gridline-color: {t["grid"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 8px;
            }}
            QTableWidget:focus {{
                border: 2px solid {t["border_focus"]};
            }}
            QTableWidget::item {{
                padding: 6px 10px;
                border: none;
                font-family: "Consolas", monospace;
                font-size: 12px;
            }}
            QTableWidget::item:hover {{
                background-color: {t["row_hover"]};
            }}
            QTableWidget::item:selected {{
                background-color: {t["row_selected"]};
                color: {t["text_main"]};
            }}
            QHeaderView::section {{
                background-color: {t["header_bg"]};
                color: {t["text_muted"]};
                border: none;
                border-bottom: 1px solid {t["border_subtle"]};
                padding: 7px 10px;
                font-size: 11px;
                font-weight: 700;
                letter-spacing: 0.05em;
                text-transform: uppercase;
                font-family: "Segoe UI", system-ui, sans-serif;
            }}
            QPushButton#secondaryBtn {{
                background-color: {t["bg_elevated"]};
                color: {t["text_main"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 7px;
                font-weight: 500;
                padding: 6px 16px;
                font-size: 12px;
            }}
            QPushButton#secondaryBtn:hover {{
                border-color: {t["border_highlight"]};
                background-color: {t["bg_hover"]};
            }}
            QPushButton#secondaryBtn:pressed {{
                background-color: {t["bg_pressed"]};
            }}
            QPushButton#secondaryBtn:focus {{
                border: 2px solid {t["border_focus"]};
            }}
            QPushButton#primaryActionBtn {{
                background-color: {t["accent"]};
                color: #ffffff;
                border: 1px solid {"rgba(255, 255, 255, 0.15)" if dark else "transparent"};
                border-radius: 7px;
                font-weight: 600;
                padding: 6px 18px;
                font-size: 12px;
            }}
            QPushButton#primaryActionBtn:hover {{
                background-color: {t["accent_hover"]};
            }}
            QPushButton#primaryActionBtn:pressed {{
                background-color: {t["accent_pressed"]};
            }}
            QPushButton#primaryActionBtn:focus {{
                border: 2px solid {t["border_focus"]};
            }}
        """)

