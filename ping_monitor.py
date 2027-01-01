#!/usr/bin/env python3
"""
Ping Check Enhanced - Multi-Host Network Monitor (Pure PySide6)
Professional Desktop Edition
"""

from collections import deque
import csv
import json
import math
import os
import re
import signal
import sys
import tempfile
import time
from pathlib import Path

from PySide6.QtCore import (
    Qt, Slot, Signal, QSize, QTimer, QPointF, QRectF, QThreadPool,
    QItemSelection, QItemSelectionModel, QSignalBlocker,
)
from PySide6.QtGui import (
    QBrush, QColor, QFont, QFontMetrics, QIcon, QPainter, QPen,
    QLinearGradient, QPainterPath, QPixmap, QPolygonF, QFontDatabase, QKeySequence,
)
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QLabel, QVBoxLayout, QHBoxLayout,
    QGridLayout, QSplitter, QFileDialog, QAbstractItemView, QHeaderView,
    QTableWidget, QTableWidgetItem, QLineEdit, QDialog, QTextEdit,
    QPushButton, QSpinBox, QDoubleSpinBox, QFrame, QMessageBox, QMenu,
    QStyledItemDelegate, QStyleOptionViewItem, QStyle, QTabWidget, QButtonGroup,
)
from core import (
    build_summary_info,
    compute_host_stats,
    create_host_record,
    export_report_csv as write_csv_report,
    export_report_xlsx as write_xlsx_report,
    export_summary_txt as write_summary_txt,
    get_dns_detected_time,
    is_down_status,
    record_probe_result,
    sanitize_csv_cell as _sanitize_csv_cell,
)
from probes import (
    MAX_CONCURRENT_PROBES,
    ProbeResult,
    ProbeTask,
    calculate_percentile,
    calculate_rfc3550_jitter,
    normalize_targets,
)


from ui_dialogs import DNSIssuesDialog, HostDetailDialog
from ui_widgets import (
    BrandIconWidget,
    CardFrame,
    HostInspectorPanel,
    LatencyChart,
    MetricCard,
    SortableTableWidgetItem,
    SparklineDelegate,
    TRACE_RANK_LIMIT,
    _arrow_icon_url,
    _check_icon_url,
    _ensure_system_fonts,
    _extract_host_rtt_metrics,
    _make_vector_icon,
    _theme_tokens,
    rank_best_hosts,
    rank_worst_hosts,
)



# ---------------------------------------------------------------------------
# Main Application
# ---------------------------------------------------------------------------
class PingMonitorApp(QMainWindow):
    PACKET_SIZE_BYTES = 56
    PING_INTERVAL_SECONDS = 1.0
    GRAPH_HISTORY_POINTS = 60
    TIMEOUT_SECONDS = 2.0
    MAX_LOG_ENTRIES = 1000
    CONFIG_FILE = Path(__file__).resolve().with_name("ping_monitor_config.json")

    def __init__(self, config_path: str | Path | None = None):
        super().__init__()
        self._config_file = Path(config_path) if config_path is not None else None
        self._start_maximized = False
        self.hosts = []
        self.config_warning = None
        self.is_monitoring = False
        self._run_id = 0
        self.probe_task = None
        self._stop_pending = False
        self.probe_pool = QThreadPool(self)
        self.probe_pool.setMaxThreadCount(1)
        self.host_data = {}
        self._host_items = {}
        self._down_host_items = {}
        self.vertical_splitter = None
        self.lower_splitter = None
        self._last_down_signature = None
        self._dns_error_count = 0
        self._active_sort_col = None
        self._active_sort_order = Qt.AscendingOrder
        self._compact_rows = True
        self._config_collapsed = False
        self._lower_collapsed = False
        self._status_filter = "all"
        self._chart_mode = "best"
        self._pinned_hosts: dict[str, None] = {}
        self._updating_table_items = False
        self._show_p95_line = True
        self._event_filter = "all"
        self._event_log: deque[tuple[str, str, str, str]] = deque(maxlen=500)
        self._events_dirty = False
        self._dirty_hosts: set[str] = set()
        self._host_metrics_cache: dict[str, tuple[float | None, float | None]] = {}
        self._mono_font = QFont("Consolas", 10)
        self._mono_font.setStyleHint(QFont.Monospace)
        self._session_start_ts: float | None = None
        self._session_elapsed_secs: float = 0.0
        self._last_total_checks: int = 0
        self._last_rate_ts: float | None = None
        self._probe_rate_pps: float = 0.0

        self.packet_size_bytes = self.PACKET_SIZE_BYTES
        self.ping_interval_seconds = self.PING_INTERVAL_SECONDS
        self.graph_history_points = self.GRAPH_HISTORY_POINTS
        self.timeout_seconds = self.TIMEOUT_SECONDS
        self.max_concurrent_probes = MAX_CONCURRENT_PROBES

        self.setWindowTitle("Ping Check — NOC Telemetry Monitor")
        screen = QApplication.primaryScreen()
        if screen is not None:
            available = screen.availableGeometry()
            width = min(1400, int(available.width() * 0.94))
            height = min(920, int(available.height() * 0.92))
            self.resize(width, height)
            win_w, win_h = width, height
        else:
            self.resize(1280, 800)
            win_w, win_h = 1280, 800

        self._is_dark = True
        _ensure_system_fonts()

        self.build_ui()
        self.apply_style()
        min_w = max(860, self.minimumSizeHint().width())
        min_h = min(560, win_h)
        self.setMinimumSize(min_w, min_h)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_dashboard)
        self.timer.start(1000)

        self.load_config()

    # ------------------------------------------------------------------ UI
    def build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(14, 10, 14, 10)
        root.setSpacing(8)

        # Compact NOC Header bar
        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 0)
        header.setSpacing(10)

        self.brand_icon = BrandIconWidget(size=32)
        header.addWidget(self.brand_icon, 0, Qt.AlignVCenter)

        title_col = QVBoxLayout()
        title_col.setSpacing(1)

        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(0, 0, 0, 0)
        brand_row.setSpacing(8)

        self.title_label = QLabel("PING CHECK")
        self.title_label.setObjectName("brandTitle")
        self.title_label.setTextFormat(Qt.PlainText)
        brand_row.addWidget(self.title_label)

        self.version_badge = QLabel("PRO")
        self.version_badge.setObjectName("brandBadge")
        self.version_badge.setTextFormat(Qt.PlainText)
        brand_row.addWidget(self.version_badge)

        self.subtitle_label = QLabel("NOC Telemetry & Latency Command Console")
        self.subtitle_label.setObjectName("brandSubtitle")
        self.subtitle_label.setTextFormat(Qt.PlainText)
        brand_row.addWidget(self.subtitle_label)
        brand_row.addStretch()

        title_col.addLayout(brand_row)
        header.addLayout(title_col, 1)

        right_box = QHBoxLayout()
        right_box.setSpacing(6)
        right_box.setAlignment(Qt.AlignRight | Qt.AlignVCenter)

        self.toggle_config_btn = QPushButton("Config ▴")
        self.toggle_config_btn.setObjectName("headerChipBtn")
        self.toggle_config_btn.setAccessibleName("Toggle configuration bar")
        self.toggle_config_btn.setCursor(Qt.PointingHandCursor)
        self.toggle_config_btn.setFixedHeight(28)
        self.toggle_config_btn.setToolTip("Collapse or expand the target & probe configuration bar")
        self.toggle_config_btn.clicked.connect(self.toggle_config_panel)

        self.toggle_lower_btn = QPushButton("Panels ▴")
        self.toggle_lower_btn.setObjectName("headerChipBtn")
        self.toggle_lower_btn.setAccessibleName("Toggle lower telemetry panels")
        self.toggle_lower_btn.setCursor(Qt.PointingHandCursor)
        self.toggle_lower_btn.setFixedHeight(28)
        self.toggle_lower_btn.setToolTip("Collapse or expand lower chart & diagnostic panels to maximize visible host rows")
        self.toggle_lower_btn.clicked.connect(self.toggle_lower_panel)

        self.density_btn = QPushButton("Compact")
        self.density_btn.setObjectName("headerChipBtn")
        self.density_btn.setAccessibleName("Toggle table row density")
        self.density_btn.setCursor(Qt.PointingHandCursor)
        self.density_btn.setFixedHeight(28)
        self.density_btn.setToolTip("Toggle table row density (Compact 25px / Comfort 32px)")
        self.density_btn.clicked.connect(self.toggle_density)

        self.theme_btn = QPushButton()
        self.theme_btn.setFixedSize(34, 28)
        self.theme_btn.setCursor(Qt.PointingHandCursor)
        self.theme_btn.clicked.connect(self.toggle_theme)
        self.theme_btn.setObjectName("themeToggleBtn")

        self.status_pill = QLabel("IDLE")
        self.status_pill.setObjectName("statusIdle")
        self.status_pill.setTextFormat(Qt.PlainText)
        self.status_pill.setFixedHeight(28)
        self.status_pill.setAlignment(Qt.AlignCenter)
        self.status_pill.setMinimumWidth(104)

        right_box.addWidget(self.toggle_config_btn)
        right_box.addWidget(self.toggle_lower_btn)
        right_box.addWidget(self.density_btn)
        right_box.addWidget(self.theme_btn)
        right_box.addWidget(self.status_pill)
        header.addLayout(right_box)
        root.addLayout(header)

        # 6-Card High-Density NOC KPI Ribbon
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(8)
        self.card_fleet = MetricCard("Targets", "0 Targets", "Awaiting start", accent_color="#6366f1")
        self.card_reachability = MetricCard("Reachability", "100%", "0 up · 0 degraded", accent_color="#34d399")
        self.card_latency = MetricCard("Average RTT", "—", "Min / Max —", accent_color="#38bdf8")
        self.card_p95_jitter = MetricCard("P95 / Jitter", "—", "Jitter — ms", accent_color="#fbbf24")
        self.card_loss = MetricCard("ICMP Loss", "0.0%", "0 dropped / 0 sent", accent_color="#fb7185")
        self.card_session = MetricCard("Session & Rate", "00:00:00", "0.0 probes/s", accent_color="#a78bfa")
        for card in (
            self.card_fleet,
            self.card_reachability,
            self.card_latency,
            self.card_p95_jitter,
            self.card_loss,
            self.card_session,
        ):
            kpi_row.addWidget(card, 1)
        root.addLayout(kpi_row)

        # Target Configuration & Parameter Deck (Collapsible 2-Row Command Bar)
        self.config_card = CardFrame()
        config_layout = QVBoxLayout(self.config_card)
        config_layout.setContentsMargins(12, 8, 12, 8)
        config_layout.setSpacing(6)

        # Row 1: Target Fleet Input & Primary Start/Stop CTA
        row1 = QHBoxLayout()
        row1.setSpacing(8)

        target_badge = QLabel("TARGETS:")
        target_badge.setObjectName("sectionCaption")
        target_badge.setTextFormat(Qt.PlainText)
        row1.addWidget(target_badge)

        self.host_entry = QLineEdit()
        self.host_entry.setAccessibleName("Target hosts, IPs, or CIDRs")
        self.host_entry.setText("8.8.8.8, 1.1.1.1, google.com")
        self.host_entry.setPlaceholderText("Enter target IPs, domains, or CIDRs separated by commas (e.g. 8.8.8.8, 1.1.1.1, 10.0.0.0/24)")
        self.host_entry.setClearButtonEnabled(True)
        self.host_entry.setFixedHeight(32)
        row1.addWidget(self.host_entry, 1)

        self.import_btn = QPushButton("Import List")
        self.import_btn.setAccessibleName("Import host list from file")
        self.import_btn.clicked.connect(self.import_hosts_from_file)
        self.import_btn.setObjectName("secondaryBtn")
        self.import_btn.setCursor(Qt.PointingHandCursor)
        self.import_btn.setFixedHeight(32)
        row1.addWidget(self.import_btn)

        self.save_config_btn = QPushButton("Save Config")
        self.save_config_btn.setAccessibleName("Save current configuration")
        self.save_config_btn.clicked.connect(self.save_config)
        self.save_config_btn.setObjectName("secondaryBtn")
        self.save_config_btn.setCursor(Qt.PointingHandCursor)
        self.save_config_btn.setFixedHeight(32)
        row1.addWidget(self.save_config_btn)

        self.start_btn = QPushButton("Start Monitoring")
        self.start_btn.setAccessibleName("Start or stop monitoring")
        self.start_btn.setObjectName("primaryBtn")
        self.start_btn.setCursor(Qt.PointingHandCursor)
        self.start_btn.setFixedHeight(32)
        self.start_btn.setMinimumWidth(144)
        self.start_btn.setIconSize(QSize(13, 13))
        self.start_btn.clicked.connect(self.toggle_monitoring)
        row1.addWidget(self.start_btn)

        config_layout.addLayout(row1)

        # Row 2: Parameters & Export Actions (Compact Baseline)
        row2 = QHBoxLayout()
        row2.setSpacing(6)

        # Payload
        pkt_box = QHBoxLayout()
        pkt_box.setSpacing(4)
        pkt_lbl = QLabel("Size:")
        pkt_lbl.setObjectName("paramLabel")
        pkt_lbl.setTextFormat(Qt.PlainText)
        self.packet_spin = QSpinBox()
        self.packet_spin.setRange(0, 65500)
        self.packet_spin.setValue(56)
        self.packet_spin.setSuffix(" B")
        self.packet_spin.setMinimumWidth(76)
        self.packet_spin.setFixedHeight(26)
        self.packet_spin.setToolTip("ICMP payload size in bytes (0 to 65500).")
        pkt_box.addWidget(pkt_lbl)
        pkt_box.addWidget(self.packet_spin)
        row2.addLayout(pkt_box)

        # Interval
        int_box = QHBoxLayout()
        int_box.setSpacing(4)
        int_lbl = QLabel("Interval:")
        int_lbl.setObjectName("paramLabel")
        int_lbl.setTextFormat(Qt.PlainText)
        self.interval_spin = QDoubleSpinBox()
        self.interval_spin.setRange(0.1, 3600.0)
        self.interval_spin.setDecimals(1)
        self.interval_spin.setSingleStep(0.1)
        self.interval_spin.setValue(1.0)
        self.interval_spin.setSuffix(" s")
        self.interval_spin.setMinimumWidth(72)
        self.interval_spin.setFixedHeight(26)
        self.interval_spin.setToolTip("Repeat cycle interval per host.")
        int_box.addWidget(int_lbl)
        int_box.addWidget(self.interval_spin)
        row2.addLayout(int_box)

        # Timeout
        to_box = QHBoxLayout()
        to_box.setSpacing(4)
        to_lbl = QLabel("Timeout:")
        to_lbl.setObjectName("paramLabel")
        to_lbl.setTextFormat(Qt.PlainText)
        self.timeout_spin = QDoubleSpinBox()
        self.timeout_spin.setRange(0.1, 10.0)
        self.timeout_spin.setDecimals(1)
        self.timeout_spin.setSingleStep(0.1)
        self.timeout_spin.setValue(2.0)
        self.timeout_spin.setSuffix(" s")
        self.timeout_spin.setMinimumWidth(72)
        self.timeout_spin.setFixedHeight(26)
        self.timeout_spin.setToolTip("Maximum wait time for each ICMP echo reply.")
        to_box.addWidget(to_lbl)
        to_box.addWidget(self.timeout_spin)
        row2.addLayout(to_box)

        # History Window
        win_box = QHBoxLayout()
        win_box.setSpacing(4)
        win_lbl = QLabel("Window:")
        win_lbl.setObjectName("paramLabel")
        win_lbl.setTextFormat(Qt.PlainText)
        self.history_spin = QSpinBox()
        self.history_spin.setRange(1, 10000)
        self.history_spin.setValue(60)
        self.history_spin.setSuffix(" pts")
        self.history_spin.setMinimumWidth(78)
        self.history_spin.setFixedHeight(26)
        self.history_spin.setToolTip("Graph telemetry sample window points.")
        win_box.addWidget(win_lbl)
        win_box.addWidget(self.history_spin)
        row2.addLayout(win_box)

        # Max Concurrency
        conc_box = QHBoxLayout()
        conc_box.setSpacing(4)
        conc_lbl = QLabel("Parallel:")
        conc_lbl.setObjectName("paramLabel")
        conc_lbl.setTextFormat(Qt.PlainText)
        self.concurrency_spin = QSpinBox()
        self.concurrency_spin.setRange(1, MAX_CONCURRENT_PROBES)
        self.concurrency_spin.setValue(MAX_CONCURRENT_PROBES)
        self.concurrency_spin.setSuffix(" hosts")
        self.concurrency_spin.setMinimumWidth(94)
        self.concurrency_spin.setFixedHeight(26)
        self.concurrency_spin.setToolTip(
            f"Maximum number of simultaneous ICMP/DNS probes (application limit: {MAX_CONCURRENT_PROBES})."
        )
        conc_box.addWidget(conc_lbl)
        conc_box.addWidget(self.concurrency_spin)
        row2.addLayout(conc_box)

        row2.addStretch()

        self.clear_btn = QPushButton("Clear")
        self.clear_btn.setAccessibleName("Clear monitoring history")
        self.clear_btn.clicked.connect(self.clear_history)
        self.clear_btn.setEnabled(False)
        self.clear_btn.setObjectName("secondaryBtn")
        self.clear_btn.setCursor(Qt.PointingHandCursor)
        self.clear_btn.setFixedHeight(26)
        row2.addWidget(self.clear_btn)

        self.export_btn = QPushButton("Export")
        self.export_btn.setAccessibleName("Export telemetry report")
        self.export_btn.setObjectName("exportBtn")
        self.export_btn.setCursor(Qt.PointingHandCursor)
        self.export_btn.setFixedHeight(26)
        self.export_btn.setIconSize(QSize(13, 13))
        self.export_btn.setToolTip("Export telemetry report (CSV, Excel XLSX, or Summary TXT)")
        self.export_menu = QMenu(self)
        self.export_csv_action = self.export_menu.addAction("Export CSV (.csv)")
        self.export_csv_action.triggered.connect(self.export_report_csv)
        self.export_xlsx_action = self.export_menu.addAction("Export Excel (.xlsx)")
        self.export_xlsx_action.triggered.connect(self.export_report_xlsx)
        self.export_txt_action = self.export_menu.addAction("Export Summary (.txt)")
        self.export_txt_action.triggered.connect(self.export_report_summary)
        self.export_btn.setMenu(self.export_menu)
        self.export_csv_btn = self.export_csv_action
        self.export_xlsx_btn = self.export_xlsx_action
        self.export_txt_btn = self.export_txt_action
        self._set_export_enabled(False)
        row2.addWidget(self.export_btn)

        config_layout.addLayout(row2)
        root.addWidget(self.config_card)

        # Main splitter
        self.vertical_splitter = QSplitter(Qt.Vertical)
        self.vertical_splitter.setObjectName("verticalSplitter")
        root.addWidget(self.vertical_splitter, 1)

        # Upper Deck: Live Telemetry Table (13 columns + Quick Filter Chips)
        dash_card = CardFrame()
        dash_layout = QVBoxLayout(dash_card)
        dash_layout.setContentsMargins(12, 8, 12, 8)
        dash_layout.setSpacing(6)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(6)
        dash_title = QLabel("LIVE TELEMETRY")
        dash_title.setObjectName("strongLabel")
        dash_title.setTextFormat(Qt.PlainText)
        top.addWidget(dash_title)

        # Quick Status Filter Chips
        self._filter_group = QButtonGroup(self)
        self._filter_group.setExclusive(True)
        self.filter_all_btn = QPushButton("All (0)")
        self.filter_online_btn = QPushButton("Online (0)")
        self.filter_degraded_btn = QPushButton("Degraded (0)")
        self.filter_down_btn = QPushButton("Down (0)")
        for mode_key, btn in (
            ("all", self.filter_all_btn),
            ("online", self.filter_online_btn),
            ("degraded", self.filter_degraded_btn),
            ("down", self.filter_down_btn),
        ):
            btn.setObjectName("filterChipBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(26)
            btn.clicked.connect(lambda checked=False, m=mode_key: self._set_status_filter(m))
            self._filter_group.addButton(btn)
            top.addWidget(btn)
        self.filter_all_btn.setChecked(True)

        self.search_box = QLineEdit()
        self.search_box.setAccessibleName("Filter telemetry hosts or status")
        self.search_box.setPlaceholderText("Filter host or status (Ctrl+F)...")
        self.search_box.setClearButtonEnabled(True)
        self.search_box.textChanged.connect(self.filter_table)
        self.search_box.setMinimumWidth(150)
        self.search_box.setMaximumWidth(210)
        self.search_box.setFixedHeight(26)
        self.search_box.setObjectName("searchBox")
        top.addWidget(self.search_box)

        self.dns_issues_btn = QPushButton("0 DNS Issues")
        self.dns_issues_btn.setAccessibleName("Inspect isolated DNS resolution issues")
        self.dns_issues_btn.setObjectName("dnsIssuesBtn")
        self.dns_issues_btn.setCursor(Qt.PointingHandCursor)
        self.dns_issues_btn.setFixedHeight(26)
        self.dns_issues_btn.setToolTip("View hostnames with DNS resolution failures (isolated from telemetry)")
        self.dns_issues_btn.clicked.connect(self.open_dns_issues_dialog)
        top.addWidget(self.dns_issues_btn)

        top.addStretch()

        self.host_count_label = QLabel("0 up / 0 total")
        self.host_count_label.setObjectName("captionLabel")
        self.host_count_label.setTextFormat(Qt.PlainText)
        top.addWidget(self.host_count_label)
        dash_layout.addLayout(top)

        self.table = QTableWidget()
        self.table.setObjectName("liveTelemetryTable")
        self.table.setAccessibleName("Live telemetry matrix")
        self.table.setColumnCount(13)
        self.table.setHorizontalHeaderLabels([
            "Host / IP", "Status", "Sent/Recv", "Latency", "Loss %",
            "Fails", "Min", "Avg", "Max", "P95", "Jitter", "Trend", "Last Down",
        ])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(25)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(False)
        self.table.setShowGrid(True)
        self.table.setToolTip(
            "Check boxes or Ctrl/Shift-click rows to compare multiple traces in Selected mode "
            "(in Selected mode, click rows directly to toggle) • Double-click to inspect details"
        )
        self.table.viewport().setCursor(Qt.PointingHandCursor)
        self.table.doubleClicked.connect(self.on_table_double_click)
        self.table.itemChanged.connect(self._on_table_item_changed)
        self.table.itemSelectionChanged.connect(lambda: self._on_table_selection_changed(self.table))
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_table_context_menu)
        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self._sparkline_delegate = SparklineDelegate(self.table)
        self.table.setItemDelegateForColumn(11, self._sparkline_delegate)

        h = self.table.horizontalHeader()
        h.setFixedHeight(30)
        h.setSectionsClickable(True)
        h.setSortIndicatorShown(False)
        h.sectionClicked.connect(self.on_table_header_clicked)
        h.setSectionResizeMode(QHeaderView.Interactive)
        h.setStretchLastSection(True)
        col_widths = (190, 106, 76, 86, 66, 52, 82, 82, 84, 84, 78, 98, 130)
        right_cols = {2, 3, 4, 5, 6, 7, 8, 9, 10, 12}
        for col_idx, width in enumerate(col_widths):
            self.table.setColumnWidth(col_idx, width)
            hdr_item = self.table.horizontalHeaderItem(col_idx)
            if hdr_item is not None:
                align = Qt.AlignCenter if col_idx == 11 else (Qt.AlignRight if col_idx in right_cols else Qt.AlignLeft)
                hdr_item.setTextAlignment(align | Qt.AlignVCenter)
        dash_layout.addWidget(self.table)
        self.vertical_splitter.addWidget(dash_card)

        # Lower Deck: Left Chart Card + Right 3-Tab Diagnostic Workspace
        self.lower_splitter = QSplitter(Qt.Horizontal)
        self.lower_splitter.setObjectName("lowerSplitter")

        chart_card = CardFrame()
        chart_layout = QVBoxLayout(chart_card)
        chart_layout.setContentsMargins(10, 8, 10, 8)
        chart_layout.setSpacing(6)

        chart_bar = QHBoxLayout()
        chart_bar.setContentsMargins(2, 0, 2, 0)
        chart_bar.setSpacing(6)
        chart_lbl = QLabel("TRACE MODE:")
        chart_lbl.setObjectName("sectionCaption")
        chart_lbl.setTextFormat(Qt.PlainText)
        chart_bar.addWidget(chart_lbl)

        self._chart_mode_group = QButtonGroup(self)
        self._chart_mode_group.setExclusive(True)
        self.chart_best_btn = QPushButton("Best 15")
        self.chart_all_btn = self.chart_best_btn  # Backwards-compatible attribute alias
        self.chart_worst_btn = QPushButton("Worst 15")
        self.chart_sel_btn = QPushButton("Selected")
        self.chart_best_btn.setToolTip("Show the 15 best-performing targets (lowest packet loss and RTT)")
        self.chart_best_btn.setAccessibleName("Trace mode Best 15")
        self.chart_worst_btn.setToolTip("Show the 15 worst-performing targets (highest packet loss and RTT)")
        self.chart_worst_btn.setAccessibleName("Trace mode Worst 15")
        self.chart_sel_btn.setToolTip("Compare all hosts checked or selected in Live Telemetry")
        self.chart_sel_btn.setAccessibleName("Trace mode Selected hosts")
        for mode_key, btn in (
            ("best", self.chart_best_btn),
            ("worst", self.chart_worst_btn),
            ("selected", self.chart_sel_btn),
        ):
            btn.setObjectName("filterChipBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(24)
            btn.clicked.connect(lambda checked=False, m=mode_key: self._set_chart_mode(m))
            self._chart_mode_group.addButton(btn)
            chart_bar.addWidget(btn)
        self.chart_best_btn.setChecked(True)

        self.chart_clear_sel_btn = QPushButton("Clear")
        self.chart_clear_sel_btn.setObjectName("miniToolBtn")
        self.chart_clear_sel_btn.setCursor(Qt.PointingHandCursor)
        self.chart_clear_sel_btn.setFixedHeight(24)
        self.chart_clear_sel_btn.setToolTip("Clear all selected / checked hosts from trace comparison")
        self.chart_clear_sel_btn.setAccessibleName("Clear selected hosts")
        self.chart_clear_sel_btn.clicked.connect(self.clear_trace_selection)
        self.chart_clear_sel_btn.setVisible(False)
        chart_bar.addWidget(self.chart_clear_sel_btn)

        chart_bar.addStretch()

        self.p95_toggle_btn = QPushButton("P95 Line")
        self.p95_toggle_btn.setAccessibleName("Toggle P95 reference line")
        self.p95_toggle_btn.setObjectName("filterChipBtn")
        self.p95_toggle_btn.setCheckable(True)
        self.p95_toggle_btn.setChecked(True)
        self.p95_toggle_btn.setCursor(Qt.PointingHandCursor)
        self.p95_toggle_btn.setFixedHeight(24)
        self.p95_toggle_btn.clicked.connect(self._toggle_p95_line)
        chart_bar.addWidget(self.p95_toggle_btn)

        chart_layout.addLayout(chart_bar)

        self.chart = LatencyChart()
        self.chart.setAccessibleName("Latency telemetry waveform chart")
        self.chart.set_mode("best", "BEST 15")
        self.chart.host_clicked.connect(self._on_chart_host_clicked)
        chart_layout.addWidget(self.chart, 1)
        self.lower_splitter.addWidget(chart_card)

        # Right Diagnostic Workspace (Tabs: No Reply / Inspector / Events)
        right_card = CardFrame()
        right_layout = QVBoxLayout(right_card)
        right_layout.setContentsMargins(8, 8, 8, 8)
        right_layout.setSpacing(6)

        self.right_tabs = QTabWidget()
        self.right_tabs.setObjectName("nocTabs")

        # Tab 0: No ICMP Reply
        down_tab = QWidget()
        down_layout = QVBoxLayout(down_tab)
        down_layout.setContentsMargins(4, 6, 4, 4)
        down_layout.setSpacing(6)
        self.down_summary_label = QLabel("No targets monitored")
        self.down_summary_label.setObjectName("healthyLabel")
        self.down_summary_label.setTextFormat(Qt.PlainText)
        down_layout.addWidget(self.down_summary_label)

        self.down_table = QTableWidget()
        self.down_table.setObjectName("noReplyTable")
        self.down_table.setAccessibleName("Targets without ICMP reply")
        self.down_table.setColumnCount(6)
        self.down_table.setHorizontalHeaderLabels(
            ["Host", "Status", "Fails", "Loss", "Last Failed", "Detail"]
        )
        self.down_table.verticalHeader().setVisible(False)
        self.down_table.verticalHeader().setDefaultSectionSize(26)
        self.down_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.down_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.down_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.down_table.setAlternatingRowColors(True)
        self.down_table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.down_table.setSortingEnabled(True)
        self.down_table.setToolTip("Check boxes or select rows to include in Selected trace • Double-click to inspect details")
        self.down_table.viewport().setCursor(Qt.PointingHandCursor)
        self.down_table.itemChanged.connect(self._on_down_table_item_changed)
        self.down_table.itemSelectionChanged.connect(lambda: self._on_table_selection_changed(self.down_table))
        self.down_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.down_table.customContextMenuRequested.connect(self._show_down_table_context_menu)
        dh = self.down_table.horizontalHeader()
        dh.setFixedHeight(30)
        dh.setSortIndicatorShown(True)
        dh.setSortIndicator(0, Qt.AscendingOrder)
        dh.setSectionResizeMode(QHeaderView.Interactive)
        dh.setStretchLastSection(True)
        for col_idx, width in enumerate((136, 104, 50, 62, 138, 120)):
            self.down_table.setColumnWidth(col_idx, width)
            hdr_item = self.down_table.horizontalHeaderItem(col_idx)
            if hdr_item is not None:
                hdr_item.setTextAlignment((Qt.AlignRight if col_idx in (2, 3) else Qt.AlignLeft) | Qt.AlignVCenter)
        self.down_table.setShowGrid(True)
        self.down_table.doubleClicked.connect(self.on_down_table_double_click)
        down_layout.addWidget(self.down_table)
        self.right_tabs.addTab(down_tab, "No Reply (0)")

        # Tab 1: Embedded Host Inspector
        self.inspector_panel = HostInspectorPanel(dark=self._is_dark, parent=self)
        self.inspector_panel.popout_requested.connect(self._open_host_detail_dialog)
        self.right_tabs.addTab(self.inspector_panel, "Inspector")

        # Tab 2: Live Event Stream
        events_tab = QWidget()
        events_layout = QVBoxLayout(events_tab)
        events_layout.setContentsMargins(4, 6, 4, 4)
        events_layout.setSpacing(6)

        ev_bar = QHBoxLayout()
        ev_bar.setSpacing(4)
        self._ev_filter_group = QButtonGroup(self)
        self._ev_filter_group.setExclusive(True)
        self.ev_all_btn = QPushButton("All")
        self.ev_err_btn = QPushButton("Errors")
        self.ev_warn_btn = QPushButton("Warn")
        self.ev_ok_btn = QPushButton("OK")
        for key, btn in (
            ("all", self.ev_all_btn),
            ("ERR", self.ev_err_btn),
            ("WARN", self.ev_warn_btn),
            ("OK", self.ev_ok_btn),
        ):
            btn.setObjectName("filterChipBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(24)
            btn.clicked.connect(lambda checked=False, k=key: self._set_event_filter(k))
            self._ev_filter_group.addButton(btn)
            ev_bar.addWidget(btn)
        self.ev_all_btn.setChecked(True)
        ev_bar.addStretch()

        self.ev_clear_btn = QPushButton("Clear")
        self.ev_clear_btn.setObjectName("miniToolBtn")
        self.ev_clear_btn.setCursor(Qt.PointingHandCursor)
        self.ev_clear_btn.setFixedHeight(24)
        self.ev_clear_btn.clicked.connect(self._clear_events)
        ev_bar.addWidget(self.ev_clear_btn)
        events_layout.addLayout(ev_bar)

        self.events_table = QTableWidget()
        self.events_table.setObjectName("eventsTable")
        self.events_table.setAccessibleName("Live telemetry event stream")
        self.events_table.setColumnCount(4)
        self.events_table.setHorizontalHeaderLabels(["Time", "Lvl", "Host", "Event"])
        self.events_table.verticalHeader().setVisible(False)
        self.events_table.verticalHeader().setDefaultSectionSize(24)
        self.events_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.events_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.events_table.setAlternatingRowColors(True)
        self.events_table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.events_table.setShowGrid(True)
        self.events_table.setToolTip("Double-click an event row to inspect that target")
        self.events_table.viewport().setCursor(Qt.PointingHandCursor)
        self.events_table.doubleClicked.connect(self.on_events_table_double_click)
        eh = self.events_table.horizontalHeader()
        eh.setFixedHeight(28)
        eh.setSectionResizeMode(QHeaderView.Interactive)
        eh.setStretchLastSection(True)
        for c_idx, c_w in enumerate((82, 54, 145, 180)):
            self.events_table.setColumnWidth(c_idx, c_w)
        events_layout.addWidget(self.events_table)
        self.right_tabs.addTab(events_tab, "Events (0)")

        right_layout.addWidget(self.right_tabs)
        self.lower_splitter.addWidget(right_card)

        self.lower_splitter.setStretchFactor(0, 58)
        self.lower_splitter.setStretchFactor(1, 42)
        self.lower_splitter.setSizes([740, 520])
        self.lower_splitter.setChildrenCollapsible(False)
        self.vertical_splitter.addWidget(self.lower_splitter)
        self.vertical_splitter.setStretchFactor(0, 5)
        self.vertical_splitter.setStretchFactor(1, 4)

        self.footer_label = QLabel("ICMP Echo Prober • Ready")
        self.footer_label.setAlignment(Qt.AlignCenter)
        self.footer_label.setObjectName("appFooter")
        self.footer_label.setTextFormat(Qt.PlainText)
        root.addWidget(self.footer_label)

    # ------------------------------------------------------------------ View & Mode Toggles
    def toggle_config_panel(self):
        self._config_collapsed = not self._config_collapsed
        self.config_card.setVisible(not self._config_collapsed)
        self.toggle_config_btn.setText("Config ▾" if self._config_collapsed else "Config ▴")

    def toggle_lower_panel(self):
        self._lower_collapsed = not self._lower_collapsed
        self.lower_splitter.setVisible(not self._lower_collapsed)
        self.toggle_lower_btn.setText("Panels ▾" if self._lower_collapsed else "Panels ▴")

    def toggle_density(self):
        self._compact_rows = not self._compact_rows
        row_h = 25 if self._compact_rows else 32
        self.table.verticalHeader().setDefaultSectionSize(row_h)
        for r in range(self.table.rowCount()):
            self.table.setRowHeight(r, row_h)
        self.density_btn.setText("Compact" if self._compact_rows else "Comfort")

    def _set_status_filter(self, mode: str):
        self._status_filter = mode
        self.filter_table(self.search_box.text())

    @staticmethod
    def _mode_label_for(mode: str, selected_count: int = 0) -> str:
        if mode == "worst":
            return "WORST 15"
        if mode == "selected":
            return f"SELECTED ({selected_count})" if selected_count > 0 else "SELECTED"
        return "BEST 15"

    def _apply_table_selection_mode_for_chart(self):
        sel_mode = (
            QAbstractItemView.MultiSelection
            if self._chart_mode == "selected"
            else QAbstractItemView.ExtendedSelection
        )
        self.table.setSelectionMode(sel_mode)
        self.down_table.setSelectionMode(sel_mode)

    def _set_chart_mode(self, mode: str):
        norm_mode = "best" if mode == "all" else mode
        if norm_mode == "selected":
            # Promote any currently highlighted row(s) into pinned selection so switching
            # to Selected mode preserves them and enables effortless multi-click additions.
            current_eff = self._get_effective_selected_hosts()
            for h in current_eff:
                self._pinned_hosts[h] = None
        self._chart_mode = norm_mode
        self._apply_table_selection_mode_for_chart()
        if norm_mode == "selected":
            self._sync_checkboxes_from_pinned()
            self._sync_row_selection_from_pinned(self.table)
            self._sync_row_selection_from_pinned(self.down_table)
        eff = self._get_effective_selected_hosts()
        self.chart.set_mode(norm_mode, self._mode_label_for(norm_mode, len(eff)))
        self._update_selection_state_and_ui(refresh_chart=False)
        self.refresh_dashboard()

    def _toggle_p95_line(self):
        self._show_p95_line = self.p95_toggle_btn.isChecked()
        self.chart.set_show_p95_line(self._show_p95_line)

    def _on_chart_host_clicked(self, host: str):
        data = self.host_data.get(host)
        if data:
            self.inspector_panel.set_host(host, data)
        if self._chart_mode == "selected":
            self.chart.toggle_legend_spotlight(host)
            eff = self._get_effective_selected_hosts()
            self.chart.set_selected_hosts(eff, primary=host if host in eff else None)
            item = self._host_items.get(host)
            if item is not None and item.row() >= 0 and not self.table.isRowHidden(item.row()):
                self.table.scrollToItem(item)
            return

        eff = self._get_effective_selected_hosts()
        if len(eff) > 1 or self._pinned_hosts:
            self.chart.set_selected_hosts(eff if host in eff else [host, *eff], primary=host)
            item = self._host_items.get(host)
            if item is not None and item.row() >= 0 and not self.table.isRowHidden(item.row()):
                self.table.scrollToItem(item)
        else:
            self.chart.set_selected_host(host)
            item = self._host_items.get(host)
            if item is not None and item.row() >= 0 and not self.table.isRowHidden(item.row()):
                with QSignalBlocker(self.table), QSignalBlocker(self.table.selectionModel()):
                    self.table.selectRow(item.row())
                self.table.scrollToItem(item)

    def _open_host_detail_dialog(self, host: str):
        data = self.host_data.get(host)
        if data:
            dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
            dlg.exec()

    def _set_event_filter(self, level_filter: str):
        self._event_filter = level_filter
        self._rebuild_events_table()
        self._events_dirty = False

    def _clear_events(self):
        self._event_log.clear()
        self._rebuild_events_table()
        self._events_dirty = False

    def _record_event(self, level: str, host: str, message: str, ts: str | None = None):
        short_ts = (ts or time.strftime("%H:%M:%S"))[-8:]
        self._event_log.appendleft((short_ts, level, host, message))
        self._events_dirty = True

    def _rebuild_events_table(self):
        self.events_table.setUpdatesEnabled(False)
        try:
            self.events_table.setRowCount(0)
            t = _theme_tokens(self._is_dark)
            mono = QFont("Consolas", 9)
            for short_ts, level, host, message in list(self._event_log):
                if self._event_filter != "all" and level != self._event_filter:
                    continue
                row = self.events_table.rowCount()
                if row >= 300:
                    break
                self.events_table.insertRow(row)
                lvl_color = QColor(
                    t["status_err"] if level == "ERR" else (
                        t["status_warn"] if level == "WARN" else (
                            t["status_ok"] if level == "OK" else t["status_info"]
                        )
                    )
                )
                for col, txt in enumerate((short_ts, level, host, message)):
                    it = QTableWidgetItem(txt)
                    it.setFont(mono)
                    it.setForeground(lvl_color if col == 1 else QColor(t["text_main"]))
                    if col == 3:
                        it.setToolTip(txt)
                    self.events_table.setItem(row, col, it)
        finally:
            self.events_table.setUpdatesEnabled(True)
        self.right_tabs.setTabText(2, f"Events ({len(self._event_log)})")

    # ------------------------------------------------------------------ Theme
    def toggle_theme(self):
        self._is_dark = not self._is_dark
        self.apply_style()
        if hasattr(self, "brand_icon"):
            self.brand_icon.set_dark(self._is_dark)
        self.chart.set_dark(self._is_dark)
        self.chart.update()
        self.refresh_dashboard()

    def apply_style(self):
        dark = self._is_dark
        t = _theme_tokens(dark)
        if hasattr(self, "brand_icon"):
            self.brand_icon.set_dark(dark)

        # Action-aware deliberate accent button (Linear Lavender or Safety Crimson)
        if self.is_monitoring:
            primary = "#d9383e" if dark else "#be2b31"
            primary_hover = "#e5484d" if dark else "#9f1d22"
            primary_pressed = "#b8252b" if dark else "#881318"
            btn_text = "Stop Monitoring"
            btn_icon = _make_vector_icon("stop", "#ffffff", 13)
        elif self._stop_pending:
            primary = "#d9383e" if dark else "#be2b31"
            primary_hover = primary
            primary_pressed = primary
            btn_text = "Stopping…"
            btn_icon = _make_vector_icon("stop", t["disabled_fg"], 13)
        else:
            primary = t["accent"]
            primary_hover = t["accent_hover"]
            primary_pressed = t["accent_pressed"]
            btn_text = "Start Monitoring"
            btn_icon = _make_vector_icon("play", "#ffffff", 13)
        self.start_btn.setText(btn_text)
        self.start_btn.setIcon(btn_icon)
        if hasattr(self, "export_btn"):
            self.export_btn.setIcon(
                _make_vector_icon("download", t["text_main"], 13, disabled_color=t["disabled_fg"])
            )

        up_norm = _arrow_icon_url("up", t["text_muted"])
        up_hov = _arrow_icon_url("up", t["text_main"])
        up_dis = _arrow_icon_url("up", t["disabled_fg"])
        dn_norm = _arrow_icon_url("down", t["text_muted"])
        dn_hov = _arrow_icon_url("down", t["text_main"])
        dn_dis = _arrow_icon_url("down", t["disabled_fg"])
        check_url = _check_icon_url("#ffffff")
        menu_norm = dn_hov
        menu_dis = dn_dis

        spin_arrow_qss = ""
        if up_norm and up_hov and up_dis and dn_norm and dn_hov and dn_dis:
            spin_arrow_qss = f"""
        QSpinBox::up-arrow, QDoubleSpinBox::up-arrow {{
            image: url("{up_norm}");
            width: 8px;
            height: 6px;
        }}
        QSpinBox::up-arrow:hover, QDoubleSpinBox::up-arrow:hover {{
            image: url("{up_hov}");
        }}
        QSpinBox::up-arrow:disabled, QDoubleSpinBox::up-arrow:disabled {{
            image: url("{up_dis}");
        }}
        QSpinBox::down-arrow, QDoubleSpinBox::down-arrow {{
            image: url("{dn_norm}");
            width: 8px;
            height: 6px;
        }}
        QSpinBox::down-arrow:hover, QDoubleSpinBox::down-arrow:hover {{
            image: url("{dn_hov}");
        }}
        QSpinBox::down-arrow:disabled, QDoubleSpinBox::down-arrow:disabled {{
            image: url("{dn_dis}");
        }}
        """
        menu_indicator_qss = ""
        if menu_norm and menu_dis:
            menu_indicator_qss = f"""
        QPushButton#exportBtn::menu-indicator {{
            subcontrol-origin: padding;
            subcontrol-position: center right;
            right: 7px;
            image: url("{menu_norm}");
            width: 8px;
            height: 6px;
        }}
        QPushButton#exportBtn::menu-indicator:disabled {{
            image: url("{menu_dis}");
        }}
        """

        qss = f"""
        QMainWindow, QWidget {{
            background-color: {t["bg_main"]};
            color: {t["text_main"]};
            font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
            font-size: 12px;
        }}
        QFrame#cardFrame {{
            background-color: {t["bg_card"]};
            color: {t["text_main"]};
            border: 1px solid {t["border_subtle"]};
            border-radius: 10px;
        }}
        QFrame#metricCard {{
            background-color: {t["bg_card"]};
            border: 1px solid {t["border_subtle"]};
            border-radius: 8px;
        }}
        QLabel#metricTitle {{
            color: {t["text_caption"]};
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.4px;
            text-transform: uppercase;
        }}
        QLabel#metricValue {{
            color: {t["text_main"]};
            font-size: 16px;
            font-weight: 700;
            font-family: "Consolas", monospace;
            letter-spacing: -0.3px;
        }}
        QLabel#metricSub {{
            color: {t["text_muted"]};
            font-size: 10px;
        }}
        QSplitter::handle {{
            background: {t["border_subtle"]};
            height: 6px;
            width: 6px;
        }}
        QSplitter::handle:hover {{
            background: {t["accent"]};
        }}
        QLabel {{
            color: {t["text_main"]};
            background: transparent;
        }}
        QLabel#brandTitle {{
            font-size: 17px;
            font-weight: 800;
            letter-spacing: -0.02em;
            color: {t["text_main"]};
            font-family: "Segoe UI", system-ui, sans-serif;
        }}
        QLabel#brandBadge {{
            background-color: {"rgba(94, 106, 210, 0.18)" if dark else "#e0e7ff"};
            color: {"#a5b4fc" if dark else "#3730a3"};
            border: 1px solid {"rgba(124, 135, 242, 0.40)" if dark else "#a5b4fc"};
            border-radius: 5px;
            padding: 2px 8px;
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.8px;
            font-family: "Segoe UI", system-ui, sans-serif;
        }}
        QLabel#brandSubtitle {{
            color: {t["text_muted"]};
            font-size: 11px;
            font-weight: 400;
            font-family: "Segoe UI", system-ui, sans-serif;
        }}
        QLabel#appFooter {{
            color: {t["text_caption"]};
            font-size: 11px;
            font-family: "Consolas", monospace;
            letter-spacing: 0.2px;
        }}
        QLabel#sectionCaption {{
            color: {t["text_caption"]};
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.5px;
            text-transform: uppercase;
        }}
        QLabel#paramLabel {{
            color: {t["text_caption"]};
            font-size: 11px;
            font-weight: 600;
        }}
        QLabel#strongLabel {{
            color: {t["text_main"]};
            font-weight: 700;
            font-size: 12px;
            letter-spacing: 0.3px;
        }}
        QLabel#captionLabel {{
            color: {t["text_caption"]};
            font-size: 11px;
            font-family: "Consolas", monospace;
        }}
        QLabel#tableHint {{
            color: {t["text_caption"]};
            font-size: 11px;
            font-style: italic;
        }}
        QLabel#healthyLabel {{
            color: {t["status_ok"]};
            font-weight: 600;
        }}
        QLineEdit, QSpinBox, QDoubleSpinBox {{
            background-color: {t["bg_input"]};
            color: {t["text_main"]};
            border: 1px solid {t["border_subtle"]};
            border-radius: 7px;
            padding: 5px 9px;
            selection-background-color: {primary};
            selection-color: #ffffff;
            font-family: "Segoe UI", system-ui, sans-serif;
            font-size: 12px;
        }}
        QSpinBox, QDoubleSpinBox {{
            padding: 5px 20px 5px 8px;
        }}
        QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus {{
            border: 2px solid {t["border_focus"]};
        }}
        QSpinBox::up-button, QDoubleSpinBox::up-button {{
            subcontrol-origin: border;
            subcontrol-position: top right;
            width: 17px;
            border-left: 1px solid {t["border_subtle"]};
            border-bottom: 1px solid {t["border_subtle"]};
            border-top-right-radius: 6px;
            background: transparent;
        }}
        QSpinBox::down-button, QDoubleSpinBox::down-button {{
            subcontrol-origin: border;
            subcontrol-position: bottom right;
            width: 17px;
            border-left: 1px solid {t["border_subtle"]};
            border-bottom-right-radius: 6px;
            background: transparent;
        }}
        QSpinBox::up-button:hover, QDoubleSpinBox::up-button:hover,
        QSpinBox::down-button:hover, QDoubleSpinBox::down-button:hover {{
            background: {t["bg_hover"]};
        }}
        {spin_arrow_qss}
        QLineEdit#searchBox {{
            padding: 5px 10px;
            font-size: 12px;
            border-radius: 7px;
        }}
        QPushButton#primaryBtn {{
            background-color: {primary};
            color: #ffffff;
            border: 1px solid {"rgba(255, 255, 255, 0.16)" if dark else "transparent"};
            border-radius: 7px;
            font-weight: 600;
            font-size: 12px;
            padding: 7px 16px;
            letter-spacing: 0.2px;
        }}
        QPushButton#primaryBtn:hover {{
            background-color: {primary_hover};
        }}
        QPushButton#primaryBtn:pressed {{
            background-color: {primary_pressed};
        }}
        QPushButton#primaryBtn:focus {{
            border: 2px solid {t["border_focus"]};
        }}
        QPushButton#primaryBtn:disabled {{
            background-color: {t["disabled_bg"]};
            color: {t["disabled_fg"]};
            border: 1px solid {t["border_subtle"]};
        }}
        QPushButton#secondaryBtn, QPushButton#exportBtn {{
            background-color: {t["bg_elevated"]};
            color: {t["text_main"]};
            border: 1px solid {t["border_subtle"]};
            border-radius: 7px;
            font-weight: 500;
            font-size: 12px;
            padding: 5px 14px;
        }}
        QPushButton#exportBtn {{
            padding: 5px 24px 5px 12px;
        }}
        {menu_indicator_qss}
        QPushButton#secondaryBtn:hover, QPushButton#exportBtn:hover {{
            background-color: {t["bg_hover"]};
            border-color: {t["border_highlight"]};
        }}
        QPushButton#secondaryBtn:pressed, QPushButton#exportBtn:pressed {{
            background-color: {t["bg_pressed"]};
        }}
        QPushButton#secondaryBtn:focus, QPushButton#exportBtn:focus {{
            border: 2px solid {t["border_focus"]};
        }}
        QPushButton#secondaryBtn:disabled, QPushButton#exportBtn:disabled {{
            color: {t["disabled_fg"]};
            border-color: {t["border_subtle"]};
            background-color: {t["disabled_bg"]};
        }}
        QPushButton#themeToggleBtn, QPushButton#headerChipBtn {{
            background-color: {t["bg_elevated"]};
            color: {t["text_main"]};
            border: 1px solid {t["border_subtle"]};
            border-radius: 7px;
            font-size: 12px;
            font-weight: 600;
            padding: 3px 10px;
        }}
        QPushButton#themeToggleBtn {{
            font-size: 13px;
            padding: 2px 6px;
        }}
        QPushButton#themeToggleBtn:hover, QPushButton#headerChipBtn:hover {{
            background-color: {t["bg_hover"]};
            border-color: {t["border_highlight"]};
        }}
        QPushButton#themeToggleBtn:pressed, QPushButton#headerChipBtn:pressed {{
            background-color: {t["bg_pressed"]};
        }}
        QPushButton#themeToggleBtn:focus, QPushButton#headerChipBtn:focus {{
            border: 2px solid {t["border_focus"]};
        }}
        QPushButton#filterChipBtn {{
            background-color: {t["bg_elevated"]};
            color: {t["text_muted"]};
            border: 1px solid {t["border_subtle"]};
            border-radius: 6px;
            font-size: 11px;
            font-weight: 600;
            padding: 2px 9px;
        }}
        QPushButton#filterChipBtn:hover {{
            background-color: {t["bg_hover"]};
            color: {t["text_main"]};
            border-color: {t["border_highlight"]};
        }}
        QPushButton#filterChipBtn:checked {{
            background-color: {"rgba(99, 102, 241, 0.22)" if dark else "#e0e7ff"};
            color: {"#c7d2fe" if dark else "#3730a3"};
            border: 1px solid {t["accent"]};
        }}
        QPushButton#filterChipBtn:focus {{
            border: 2px solid {t["border_focus"]};
        }}
        QPushButton#miniToolBtn {{
            background-color: {t["bg_elevated"]};
            color: {t["text_muted"]};
            border: 1px solid {t["border_subtle"]};
            border-radius: 6px;
            font-size: 11px;
            font-weight: 600;
            padding: 2px 8px;
        }}
        QPushButton#miniToolBtn:hover {{
            background-color: {t["bg_hover"]};
            color: {t["text_main"]};
            border-color: {t["border_highlight"]};
        }}
        QPushButton#miniToolBtn:pressed {{
            background-color: {t["bg_pressed"]};
        }}
        QPushButton#miniToolBtn:focus {{
            border: 2px solid {t["border_focus"]};
        }}
        QTabWidget#nocTabs::pane {{
            border: 1px solid {t["border_subtle"]};
            border-radius: 7px;
            background-color: {t["bg_card"]};
            top: -1px;
        }}
        QTabBar::tab {{
            background-color: {t["bg_elevated"]};
            color: {t["text_muted"]};
            border: 1px solid {t["border_subtle"]};
            border-bottom: none;
            border-top-left-radius: 6px;
            border-top-right-radius: 6px;
            padding: 5px 12px;
            margin-right: 3px;
            font-size: 11px;
            font-weight: 600;
        }}
        QTabBar::tab:selected {{
            background-color: {t["bg_card"]};
            color: {t["text_main"]};
            border-color: {t["border_highlight"]};
        }}
        QTabBar::tab:hover:!selected {{
            background-color: {t["bg_hover"]};
            color: {t["text_main"]};
        }}
        QTabBar::tab:focus {{
            border: 1px solid {t["border_focus"]};
        }}
        QMenu {{
            background-color: {t["bg_card"]};
            color: {t["text_main"]};
            border: 1px solid {t["border_highlight"]};
            border-radius: 8px;
            padding: 4px;
            font-size: 12px;
        }}
        QMenu::item {{
            padding: 6px 14px;
            border-radius: 5px;
        }}
        QMenu::item:selected {{
            background-color: {t["bg_hover"]};
            color: {t["text_main"]};
        }}
        QMenu::item:disabled {{
            color: {t["disabled_fg"]};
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
            color: {t["text_main"]};
            padding: 3px 8px;
            font-family: "Consolas", monospace;
            font-size: 11px;
        }}
        QTableWidget::item:hover {{
            background-color: {t["row_hover"]};
        }}
        QTableWidget::item:selected {{
            background-color: {t["row_selected"]};
            color: {t["text_main"]};
        }}
        QTableWidget::indicator {{
            width: 14px;
            height: 14px;
            border-radius: 4px;
            border: 1.5px solid {t["text_caption"]};
            background-color: {t["bg_input"]};
        }}
        QTableWidget::indicator:hover {{
            border-color: {t["accent"]};
        }}
        QTableWidget::indicator:checked {{
            background-color: {t["accent"]};
            border: 1.5px solid {t["accent"]};
            image: url("{check_url}");
        }}
        QHeaderView::section {{
            background-color: {t["header_bg"]};
            color: {t["text_muted"]};
            border: none;
            border-bottom: 1px solid {t["border_subtle"]};
            border-right: 1px solid {t["grid"]};
            padding: 5px 10px 5px 8px;
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.05em;
            text-transform: uppercase;
            font-family: "Segoe UI", system-ui, sans-serif;
        }}
        QTableWidget#noReplyTable::item {{
            padding: 6px 6px;
        }}
        QTableWidget#noReplyTable QHeaderView::section {{
            padding: 7px 6px;
        }}
        QHeaderView {{
            background-color: {t["header_bg"]};
        }}
        QScrollBar:vertical, QScrollBar:horizontal {{
            background: transparent;
            border: none;
            width: 7px;
            height: 7px;
        }}
        QScrollBar::handle:vertical, QScrollBar::handle:horizontal {{
            background: {t["scroll_handle"]};
            border-radius: 3px;
        }}
        QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover {{
            background: {t["scroll_hover"]};
        }}
        QTableWidget#liveTelemetryTable QScrollBar:vertical, QTableWidget#noReplyTable QScrollBar:vertical {{
            width: 8px;
            background: transparent;
            margin: 34px 2px 2px 2px;
        }}
        QTableWidget#liveTelemetryTable QScrollBar::handle:vertical, QTableWidget#noReplyTable QScrollBar::handle:vertical {{
            min-height: 40px;
            background: {t["scroll_handle"]};
            border-radius: 4px;
        }}
        QTableWidget#liveTelemetryTable QScrollBar::handle:vertical:hover, QTableWidget#noReplyTable QScrollBar::handle:vertical:hover {{
            background: {t["scroll_hover"]};
        }}
        QScrollBar::add-line, QScrollBar::sub-line {{
            height: 0;
            width: 0;
        }}
        QToolTip {{
            background-color: {t["bg_elevated"]};
            color: {t["text_main"]};
            border: 1px solid {t["border_highlight"]};
            padding: 5px 9px;
            border-radius: 6px;
            font-size: 11px;
        }}
        """
        self.setStyleSheet(qss)
        theme_name = "Dark" if dark else "Light"
        self.theme_btn.setText("☾" if dark else "☀")
        self.theme_btn.setToolTip(f"{theme_name} theme selected. Click to switch.")
        self.theme_btn.setAccessibleName(f"{theme_name} theme selected")

        if hasattr(self, "chart"):
            self.chart.set_dark(dark)
        if hasattr(self, "_sparkline_delegate"):
            self._sparkline_delegate.set_dark(dark)
        if hasattr(self, "inspector_panel"):
            self.inspector_panel.set_dark(dark)
        if hasattr(self, "events_table"):
            self._rebuild_events_table()

        if not self.is_monitoring:
            if self._stop_pending:
                self._set_status_stopping()
            else:
                self._set_status_idle()
        else:
            self._set_status_running()

        if self.host_data:
            down_hosts = [
                (h, d) for h, d in self.host_data.items()
                if self._is_down_status(d.get("last_status"))
            ]
            if not down_hosts:
                self.down_summary_label.setStyleSheet(
                    f"color: {t['status_ok']}; font-weight: 600; background: transparent;"
                )
            else:
                self.down_summary_label.setStyleSheet(
                    f"color: {t['status_err']}; font-weight: 600; background: transparent;"
                )

        self._refresh_table_row_themes()
        if hasattr(self, "dns_issues_btn"):
            self.update_dns_pill(getattr(self, "_dns_error_count", 0))

    def _refresh_table_row_themes(self):
        dark = self._is_dark
        t = _theme_tokens(dark)
        text_color = QColor(t["text_main"])
        for table in (self.table, self.down_table):
            for row in range(table.rowCount()):
                for col in range(table.columnCount()):
                    item = table.item(row, col)
                    if item is not None:
                        # Clear hardcoded row background so QSS alternating, hover, and selection states render cleanly
                        item.setData(Qt.BackgroundRole, None)
                        if col == 1:
                            status = item.text()
                            if "Connected" in status:
                                item.setForeground(QColor(t["status_ok"]))
                            elif "No ICMP Reply" in status:
                                item.setForeground(QColor(t["status_warn"]))
                            elif any(k in status for k in ("Queued", "Idle")):
                                item.setForeground(QColor(t["text_muted"]))
                            else:
                                item.setForeground(QColor(t["status_err"]))
                        elif table is self.table and col in (3, 4, 5, 10):
                            item.setForeground(self._semantic_cell_color(col, item.data(Qt.UserRole), t))
                        else:
                            item.setForeground(text_color)

    @staticmethod
    def _semantic_cell_color(col: int, val: object, t: dict[str, str]) -> QColor:
        try:
            num = float(val)
        except (TypeError, ValueError):
            return QColor(t["text_main"])
        if not math.isfinite(num):
            return QColor(t["text_muted"])
        if col == 3:  # Latency
            if num >= 250.0:
                return QColor(t["status_err"])
            if num >= 100.0:
                return QColor(t["status_warn"])
        elif col == 4:  # Loss %
            if num >= 20.0:
                return QColor(t["status_err"])
            if num > 0.0:
                return QColor(t["status_warn"])
        elif col == 5:  # Fails
            if num > 0:
                return QColor(t["status_err"])
        elif col == 10:  # Jitter
            if num >= 50.0:
                return QColor(t["status_err"])
            if num >= 20.0:
                return QColor(t["status_warn"])
        return QColor(t["text_main"])

    def _set_status_idle(self):
        dark = self._is_dark
        t = _theme_tokens(dark)
        bg = "rgba(255, 255, 255, 0.06)" if dark else "rgba(15, 23, 42, 0.05)"
        border = t["border_subtle"]
        text = t["text_muted"]
        self.status_pill.setText("IDLE")
        self.status_pill.setStyleSheet(
            f"background: {bg}; color: {text}; border: 1px solid {border}; "
            "border-radius: 6px; font-weight: 700; font-size: 11px; letter-spacing: 0.8px; padding: 3px 10px; "
            'font-family: "Segoe UI", system-ui, sans-serif;'
        )

    def _set_status_running(self):
        dark = self._is_dark
        t = _theme_tokens(dark)
        bg = "rgba(52, 211, 153, 0.14)" if dark else "#dcfce7"
        border = "rgba(52, 211, 153, 0.40)" if dark else "#86efac"
        text = t["status_ok"]
        self.status_pill.setText("MONITORING")
        self.status_pill.setStyleSheet(
            f"background: {bg}; color: {text}; border: 1px solid {border}; "
            "border-radius: 6px; font-weight: 700; font-size: 11px; letter-spacing: 0.8px; padding: 3px 10px; "
            'font-family: "Segoe UI", system-ui, sans-serif;'
        )

    def _set_status_stopping(self):
        dark = self._is_dark
        t = _theme_tokens(dark)
        bg = "rgba(251, 191, 36, 0.14)" if dark else "#fef3c7"
        border = "rgba(251, 191, 36, 0.40)" if dark else "#f59e0b"
        text = t["status_warn"]
        self.status_pill.setText("STOPPING")
        self.status_pill.setStyleSheet(
            f"background: {bg}; color: {text}; border: 1px solid {border}; "
            "border-radius: 6px; font-weight: 700; font-size: 11px; letter-spacing: 0.8px; padding: 3px 10px; "
            'font-family: "Segoe UI", system-ui, sans-serif;'
        )

    def _set_export_enabled(self, enabled: bool):
        if hasattr(self, "export_btn"):
            self.export_btn.setEnabled(enabled)
        for act_name in ("export_csv_action", "export_xlsx_action", "export_txt_action"):
            act = getattr(self, act_name, None)
            if act is not None:
                act.setEnabled(enabled)

    def _get_table_selected_hosts(self, table: QTableWidget) -> list[str]:
        sel_model = table.selectionModel()
        if sel_model is None:
            return []
        rows = sorted(idx.row() for idx in sel_model.selectedRows())
        hosts: list[str] = []
        for r in rows:
            item = table.item(r, 0)
            if item is not None:
                h = item.text().strip()
                if h and (not self.host_data or self.host_data.get(h, {}).get("last_status") != "DNS Error"):
                    hosts.append(h)
        return hosts

    def _get_effective_selected_hosts(self) -> list[str]:
        valid_pinned = [
            h for h in self._pinned_hosts
            if not self.host_data or (h in self.host_data and self.host_data[h].get("last_status") != "DNS Error")
        ]
        table_sel = self._get_table_selected_hosts(self.table)
        down_sel = self._get_table_selected_hosts(self.down_table)
        if valid_pinned:
            combined = list(valid_pinned)
            # If user also multi-selected rows via Ctrl/Shift in Best/Worst mode, include them
            extra_rows = table_sel if len(table_sel) > 1 else []
            extra_down = down_sel if len(down_sel) > 1 else []
            for h in (*extra_rows, *extra_down):
                if h not in combined:
                    combined.append(h)
            return combined
        combined_rows: list[str] = []
        for h in (*table_sel, *down_sel):
            if h not in combined_rows:
                combined_rows.append(h)
        return combined_rows

    def _sync_checkboxes_from_pinned(self):
        prev_guard = self._updating_table_items
        self._updating_table_items = True
        try:
            for tbl, item_map in ((self.table, self._host_items), (self.down_table, self._down_host_items)):
                with QSignalBlocker(tbl):
                    for host, col0 in item_map.items():
                        if col0 is None or col0.row() < 0:
                            continue
                        if not (col0.flags() & Qt.ItemIsUserCheckable):
                            col0.setFlags(col0.flags() | Qt.ItemIsUserCheckable)
                        target_state = Qt.Checked if host in self._pinned_hosts else Qt.Unchecked
                        if col0.checkState() != target_state:
                            col0.setCheckState(target_state)
        finally:
            self._updating_table_items = prev_guard

    def _sync_row_selection_from_pinned(self, table: QTableWidget):
        sel_model = table.selectionModel()
        if sel_model is None:
            return
        model = table.model()
        col_end = max(0, table.columnCount() - 1)
        selection = QItemSelection()
        for r in range(table.rowCount()):
            it = table.item(r, 0)
            if it is not None and it.text() in self._pinned_hosts:
                selection.select(model.index(r, 0), model.index(r, col_end))
        with QSignalBlocker(table), QSignalBlocker(sel_model):
            sel_model.select(selection, QItemSelectionModel.ClearAndSelect | QItemSelectionModel.Rows)

    def _update_selection_state_and_ui(self, primary_host: str | None = None, refresh_chart: bool = False):
        if not hasattr(self, "chart"):
            return
        selected_hosts = self._get_effective_selected_hosts()
        sel_cnt = len(selected_hosts)
        if hasattr(self, "chart_sel_btn"):
            self.chart_sel_btn.setText(f"Selected ({sel_cnt})" if sel_cnt > 0 else "Selected")
        if hasattr(self, "chart_clear_sel_btn"):
            self.chart_clear_sel_btn.setVisible(bool(sel_cnt > 0 or self._pinned_hosts))

        if primary_host and primary_host in selected_hosts:
            focus_host = primary_host
        elif self.chart._selected_host and self.chart._selected_host in selected_hosts:
            focus_host = self.chart._selected_host
        else:
            focus_host = selected_hosts[0] if selected_hosts else None

        self.chart.set_selected_hosts(selected_hosts, primary=focus_host)
        if self._chart_mode == "selected":
            self.chart.set_mode_label(self._mode_label_for("selected", sel_cnt))
        if hasattr(self, "inspector_panel"):
            self.inspector_panel.set_host(focus_host, self.host_data.get(focus_host) if focus_host else None)
        if refresh_chart and self._chart_mode == "selected":
            self.refresh_dashboard()

    def clear_trace_selection(self):
        self._pinned_hosts.clear()
        self._sync_checkboxes_from_pinned()
        for tbl in (self.table, self.down_table):
            sel_model = tbl.selectionModel()
            if sel_model is not None:
                with QSignalBlocker(tbl), QSignalBlocker(sel_model):
                    tbl.clearSelection()
        self.chart.toggle_legend_spotlight(None)
        self._update_selection_state_and_ui(primary_host=None, refresh_chart=True)

    def _set_rows_pinned(self, hosts: list[str], pinned: bool):
        changed = False
        for h in hosts:
            if not h:
                continue
            if pinned and h not in self._pinned_hosts:
                self._pinned_hosts[h] = None
                changed = True
            elif not pinned and h in self._pinned_hosts:
                self._pinned_hosts.pop(h, None)
                changed = True
        if changed:
            self._sync_checkboxes_from_pinned()
            if self._chart_mode == "selected":
                self._sync_row_selection_from_pinned(self.table)
                self._sync_row_selection_from_pinned(self.down_table)
            primary = hosts[-1] if (pinned and hosts) else None
            self._update_selection_state_and_ui(primary_host=primary, refresh_chart=True)

    def _handle_checkbox_toggled(self, table: QTableWidget, item: QTableWidgetItem):
        if self._updating_table_items or item is None or item.column() != 0:
            return
        if not (item.flags() & Qt.ItemIsUserCheckable):
            return
        host = item.text().strip()
        if not host:
            return
        is_checked = item.checkState() == Qt.Checked
        was_pinned = host in self._pinned_hosts
        if is_checked == was_pinned:
            return
        if is_checked:
            self._pinned_hosts[host] = None
        else:
            self._pinned_hosts.pop(host, None)

        self._sync_checkboxes_from_pinned()
        row = item.row()
        sel_model = table.selectionModel()
        if sel_model is not None and row >= 0:
            idx = table.model().index(row, 0)
            with QSignalBlocker(table), QSignalBlocker(sel_model):
                if self._chart_mode == "selected":
                    cmd = QItemSelectionModel.Select if is_checked else QItemSelectionModel.Deselect
                    sel_model.select(idx, cmd | QItemSelectionModel.Rows)
                elif not is_checked:
                    sel_model.select(idx, QItemSelectionModel.Deselect | QItemSelectionModel.Rows)

        other = self.down_table if table is self.table else self.table
        other_map = self._down_host_items if other is self.down_table else self._host_items
        other_item = other_map.get(host)
        if other_item is not None and other_item.row() >= 0 and other.selectionModel() is not None:
            o_idx = other.model().index(other_item.row(), 0)
            with QSignalBlocker(other), QSignalBlocker(other.selectionModel()):
                if self._chart_mode == "selected":
                    cmd = QItemSelectionModel.Select if is_checked else QItemSelectionModel.Deselect
                    other.selectionModel().select(o_idx, cmd | QItemSelectionModel.Rows)
                elif not is_checked:
                    other.selectionModel().select(o_idx, QItemSelectionModel.Deselect | QItemSelectionModel.Rows)

        self._update_selection_state_and_ui(
            primary_host=host if is_checked else None,
            refresh_chart=True,
        )

    def _on_table_item_changed(self, item: QTableWidgetItem):
        self._handle_checkbox_toggled(self.table, item)

    def _on_down_table_item_changed(self, item: QTableWidgetItem):
        self._handle_checkbox_toggled(self.down_table, item)

    def _on_table_selection_changed(self, table: QTableWidget):
        if not hasattr(self, "chart") or self._updating_table_items:
            return
        other = self.down_table if table is self.table else self.table
        sel_model = table.selectionModel()
        selected_rows = {idx.row() for idx in sel_model.selectedRows()} if sel_model else set()

        if self._chart_mode == "selected":
            other_selected_hosts = set(self._get_table_selected_hosts(other))
            for r in range(table.rowCount()):
                if table.isRowHidden(r):
                    continue
                it = table.item(r, 0)
                if it is None:
                    continue
                h = it.text().strip()
                if not h:
                    continue
                if r in selected_rows:
                    self._pinned_hosts[h] = None
                elif h not in other_selected_hosts:
                    self._pinned_hosts.pop(h, None)
            self._sync_checkboxes_from_pinned()
            # Keep cross-table row selection synced for hosts present in both tables
            self._sync_row_selection_from_pinned(other)
            cur_row = table.currentRow()
            cur_host = None
            if cur_row in selected_rows and table.item(cur_row, 0) is not None:
                cur_host = table.item(cur_row, 0).text().strip()
            self._update_selection_state_and_ui(primary_host=cur_host, refresh_chart=True)
            return

        if selected_rows:
            if other.selectionModel() is not None:
                with QSignalBlocker(other), QSignalBlocker(other.selectionModel()):
                    other.clearSelection()
            cur_row = table.currentRow()
            if cur_row not in selected_rows:
                cur_row = min(selected_rows)
            item = table.item(cur_row, 0)
            host = item.text().strip() if item else None
            if self._pinned_hosts and len(selected_rows) == 1:
                # Preserve pinned checkboxes for Selected badge, while inspecting clicked host
                eff = self._get_effective_selected_hosts()
                self.chart.set_selected_hosts(eff, primary=host if host in eff else (eff[0] if eff else host))
                if hasattr(self, "inspector_panel"):
                    self.inspector_panel.set_host(host, self.host_data.get(host) if host else None)
            else:
                self._update_selection_state_and_ui(primary_host=host, refresh_chart=False)
            return

        other_sel_hosts = self._get_table_selected_hosts(other)
        if other_sel_hosts:
            self._update_selection_state_and_ui(primary_host=other_sel_hosts[0], refresh_chart=False)
        else:
            self._update_selection_state_and_ui(primary_host=None, refresh_chart=False)

    # ------------------------------------------------------------------ Helpers
    _is_down_status = staticmethod(is_down_status)
    _compute_host_stats = staticmethod(compute_host_stats)

    def _open_file_dialog(self, title, name_filter, save=False, default_name="", default_suffix=""):
        dialog = QFileDialog(self, title)
        dialog.setOption(QFileDialog.Option.DontUseNativeDialog, True)
        dialog.setViewMode(QFileDialog.ViewMode.Detail)
        dialog.setNameFilter(name_filter)
        dialog.setOption(QFileDialog.Option.ReadOnly, not save)
        start_dir = os.path.dirname(os.path.abspath(__file__))
        if os.path.isdir(start_dir):
            dialog.setDirectory(start_dir)
        if save:
            dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
            dialog.setFileMode(QFileDialog.FileMode.AnyFile)
            if default_suffix:
                dialog.setDefaultSuffix(default_suffix)
            if default_name:
                dialog.selectFile(default_name)
        else:
            dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptOpen)
            dialog.setFileMode(QFileDialog.FileMode.ExistingFile)
        if dialog.exec():
            selected = dialog.selectedFiles()
            if selected:
                path = selected[0]
                if default_suffix and not path.lower().endswith("." + default_suffix.lower()):
                    path = path + "." + default_suffix
                return path
        return ""

    def _msg(self, title, text, icon=QMessageBox.Information):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setTextFormat(Qt.PlainText)
        box.setText(text)
        box.setIcon(icon)
        box.setStandardButtons(QMessageBox.Ok)
        t = _theme_tokens(self._is_dark)
        box.setStyleSheet(f"""
            QMessageBox {{ background-color: {t["bg_card"]}; color: {t["text_main"]}; }}
            QLabel {{ color: {t["text_main"]}; }}
            QPushButton {{
                background-color: {t["accent"]}; color: #ffffff;
                border: 1px solid transparent; border-radius: 6px; padding: 6px 16px; min-width: 65px;
                font-weight: 600;
            }}
            QPushButton:hover {{ background-color: {t["accent_hover"]}; }}
            QPushButton:pressed {{ background-color: {t["accent_pressed"]}; }}
            QPushButton:focus {{ border: 2px solid {t["border_focus"]}; }}
        """)
        box.exec()

    def _confirm(self, title, text):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setTextFormat(Qt.PlainText)
        box.setText(text)
        box.setIcon(QMessageBox.Question)
        box.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
        box.setDefaultButton(QMessageBox.No)
        t = _theme_tokens(self._is_dark)
        box.setStyleSheet(f"""
            QMessageBox {{ background-color: {t["bg_card"]}; color: {t["text_main"]}; }}
            QLabel {{ color: {t["text_main"]}; }}
            QPushButton {{
                background-color: {t["bg_elevated"]}; color: {t["text_main"]};
                border: 1px solid {t["border_subtle"]}; border-radius: 6px; padding: 6px 16px; min-width: 65px;
                font-weight: 600;
            }}
            QPushButton:hover {{ background-color: {t["bg_hover"]}; border-color: {t["border_highlight"]}; }}
            QPushButton:pressed {{ background-color: {t["bg_pressed"]}; }}
            QPushButton:default {{
                background-color: {t["accent"]}; color: #ffffff;
                border: 1px solid transparent;
            }}
            QPushButton:default:hover {{ background-color: {t["accent_hover"]}; }}
            QPushButton:focus {{ border: 2px solid {t["border_focus"]}; }}
        """)
        return box.exec() == QMessageBox.Yes

    # ------------------------------------------------------------------ Import / Config
    def import_hosts_from_file(self):
        file_path = self._open_file_dialog(
            "Import Host List",
            "Host Lists (*.txt *.csv);;Text Files (*.txt);;CSV Files (*.csv);;All Files (*)",
            save=False,
        )
        if not file_path:
            return

        try:
            hosts = []
            seen = set()
            header_tokens = {
                "host", "hostname", "ip", "ip address", "ip_address",
                "ipv4", "ipv6", "address", "host/ip", "target", "domain", "fqdn",
            }
            header_word_re = re.compile(
                r"(?:^|[_\s/-])(ip|ipv4|ipv6|host|hostname|target|address|fqdn)(?:$|[_\s/-])"
            )

            def _is_header_label(label: str) -> bool:
                clean = label.strip().strip("\"'").lower()
                if not clean or "." in clean:
                    return False
                if clean in header_tokens:
                    return True
                return bool(header_word_re.search(clean))

            def add_host(value):
                value = str(value).split("#", 1)[0].strip().strip("\"'")
                if not value or _is_header_label(value):
                    return

                for segment in re.split(r"[,;\t]+", value):
                    segment = segment.strip().strip("\"'")
                    if not segment:
                        continue
                    paren = re.search(r"\(([^()]+)\)", segment)
                    if paren:
                        outside = re.sub(r"\([^()]*\)", "", segment).strip().strip("\"'")
                        inside = paren.group(1).strip().strip("\"'")
                        outside_is_target = bool(outside and " " not in outside and ("." in outside or ":" in outside or "/" in outside))
                        inside_is_target = bool(inside and " " not in inside and ("." in inside or ":" in inside or "/" in inside))
                        if inside_is_target and not outside_is_target:
                            segment = inside
                        elif outside_is_target:
                            segment = outside
                        elif inside and " " not in inside:
                            segment = inside
                        else:
                            segment = outside or inside
                    for candidate in re.split(r"\s+", segment):
                        candidate = candidate.strip().strip("\"'")
                        if not candidate or _is_header_label(candidate):
                            continue
                        normalized = candidate.casefold()
                        if normalized not in seen:
                            seen.add(normalized)
                            hosts.append(candidate)

            if file_path.lower().endswith(".csv"):
                with open(file_path, "r", encoding="utf-8-sig", newline="") as f:
                    rows = [r for r in csv.reader(f) if any(c.strip() for c in r) and not r[0].lstrip().startswith("#")]
                if rows:
                    headers = [c.strip().strip("\"'").lower() for c in rows[0]]
                    ip_cols = [i for i, h in enumerate(headers) if _is_header_label(h)]
                    if ip_cols:
                        preferred = next(
                            (i for i, h in enumerate(headers) if h in {"ip", "ip address", "ip_address", "host", "hostname", "target", "host/ip"}),
                            ip_cols[0],
                        )
                        for row in rows[1:]:
                            if preferred < len(row):
                                add_host(row[preferred])
                            elif row:
                                add_host(row[0])
                    else:
                        for row in rows:
                            for cell in row:
                                add_host(cell)
            else:
                with open(file_path, "r", encoding="utf-8-sig") as f:
                    for line in f:
                        line = line.split("#", 1)[0].strip()
                        if line:
                            add_host(line)

            if not hosts:
                self._msg("No Hosts Found", "No usable hosts found in file.", QMessageBox.Warning)
                return

            current = [h.strip() for h in self.host_entry.text().split(",") if h.strip()]
            merged = []
            seen_merged = set()
            for host in current + hosts:
                key = host.casefold()
                if key not in seen_merged:
                    seen_merged.add(key)
                    merged.append(host)
            self.host_entry.setText(", ".join(merged))
            self._msg("Hosts Imported", f"Successfully imported {len(hosts)} host(s).")
        except Exception as e:
            self._msg("Import Error", f"Failed to import file:\n{e}", QMessageBox.Critical)

    def _resolve_config_path(self) -> Path:
        return Path(self._config_file) if self._config_file is not None else Path(self.CONFIG_FILE)

    def save_config(self):
        config = {
            "hosts": self.host_entry.text(),
            "packet_size": self.packet_spin.value(),
            "interval": self.interval_spin.value(),
            "timeout": self.timeout_spin.value(),
            "history_points": self.history_spin.value(),
            "max_concurrent": self.concurrency_spin.value(),
            "dark_theme": self._is_dark,
            "compact_rows": self._compact_rows,
            "config_collapsed": self._config_collapsed,
            "lower_collapsed": self._lower_collapsed,
            "chart_mode": self._chart_mode,
            "show_p95_line": self._show_p95_line,
            "right_tab_index": self.right_tabs.currentIndex() if hasattr(self, "right_tabs") else 0,
            "window_width": self.width(),
            "window_height": self.height(),
            "is_maximized": self.isMaximized(),
        }
        if self.vertical_splitter is not None:
            config["vertical_splitter_sizes"] = self.vertical_splitter.sizes()
        if self.lower_splitter is not None:
            config["lower_splitter_sizes"] = self.lower_splitter.sizes()
        config_path = self._resolve_config_path()
        temporary_path = None
        try:
            config_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=config_path.parent,
                prefix=f".{config_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as config_file:
                json.dump(config, config_file, indent=2)
                config_file.flush()
                os.fsync(config_file.fileno())
                temporary_path = Path(config_file.name)
            os.replace(temporary_path, config_path)
            temporary_path = None
            self._msg("Config Saved", f"Settings saved to {config_path}")
        except (OSError, TypeError, ValueError) as error:
            self._msg("Error", f"Failed to save config:\n{error}", QMessageBox.Critical)
        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)

    def load_config(self):
        config_path = self._resolve_config_path()
        if not config_path.exists():
            return
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            if not isinstance(config, dict):
                raise ValueError("The config root must be a JSON object.")

            hosts = config.get("hosts")
            if hosts is not None:
                if not isinstance(hosts, str):
                    raise ValueError("The 'hosts' setting must be text.")
            pending_values = {}
            for key, control, integer_only in (
                ("packet_size", self.packet_spin, True),
                ("interval", self.interval_spin, False),
                ("timeout", self.timeout_spin, False),
                ("history_points", self.history_spin, True),
                ("max_concurrent", self.concurrency_spin, True),
            ):
                if key not in config:
                    continue
                value = config[key]
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise ValueError(f"The '{key}' setting must be numeric.")
                if integer_only and not isinstance(value, int):
                    raise ValueError(f"The '{key}' setting must be an integer.")
                if not math.isfinite(value):
                    raise ValueError(f"The '{key}' setting must be finite.")
                minimum = control.minimum()
                maximum = control.maximum()
                if value < minimum or value > maximum:
                    raise ValueError(
                        f"The '{key}' setting must be between {minimum} and {maximum}."
                    )
                pending_values[key] = value

            dark_theme = self._is_dark
            if "dark_theme" in config:
                if not isinstance(config["dark_theme"], bool):
                    raise ValueError("The 'dark_theme' setting must be true or false.")
                dark_theme = config["dark_theme"]

            is_maximized = False
            if "is_maximized" in config:
                if not isinstance(config["is_maximized"], bool):
                    raise ValueError("The 'is_maximized' setting must be true or false.")
                is_maximized = config["is_maximized"]

            compact_rows = self._compact_rows
            if "compact_rows" in config:
                if not isinstance(config["compact_rows"], bool):
                    raise ValueError("The 'compact_rows' setting must be true or false.")
                compact_rows = config["compact_rows"]

            config_collapsed = self._config_collapsed
            if "config_collapsed" in config:
                if not isinstance(config["config_collapsed"], bool):
                    raise ValueError("The 'config_collapsed' setting must be true or false.")
                config_collapsed = config["config_collapsed"]

            lower_collapsed = self._lower_collapsed
            if "lower_collapsed" in config:
                if not isinstance(config["lower_collapsed"], bool):
                    raise ValueError("The 'lower_collapsed' setting must be true or false.")
                lower_collapsed = config["lower_collapsed"]

            chart_mode = self._chart_mode
            if "chart_mode" in config:
                raw_chart_mode = config["chart_mode"]
                if raw_chart_mode == "all":
                    raw_chart_mode = "best"
                if raw_chart_mode not in ("best", "worst", "selected"):
                    raise ValueError("The 'chart_mode' setting must be 'best', 'worst', or 'selected'.")
                chart_mode = raw_chart_mode

            show_p95_line = self._show_p95_line
            if "show_p95_line" in config:
                if not isinstance(config["show_p95_line"], bool):
                    raise ValueError("The 'show_p95_line' setting must be true or false.")
                show_p95_line = config["show_p95_line"]

            right_tab_index = self.right_tabs.currentIndex() if hasattr(self, "right_tabs") else 0
            if "right_tab_index" in config:
                if isinstance(config["right_tab_index"], bool) or not isinstance(config["right_tab_index"], int):
                    raise ValueError("The 'right_tab_index' setting must be an integer.")
                right_tab_index = max(0, min(2, config["right_tab_index"]))

            # Apply only after every field passes validation, so malformed files
            # leave the complete set of defaults intact.
            if hosts is not None:
                self.host_entry.setText(hosts)
            for key, value in pending_values.items():
                {
                    "packet_size": self.packet_spin,
                    "interval": self.interval_spin,
                    "timeout": self.timeout_spin,
                    "history_points": self.history_spin,
                    "max_concurrent": self.concurrency_spin,
                }[key].setValue(value)
            self._is_dark = dark_theme
            self.packet_size_bytes = self.packet_spin.value()
            self.ping_interval_seconds = self.interval_spin.value()
            self.graph_history_points = self.history_spin.value()
            self.timeout_seconds = self.timeout_spin.value()
            self.max_concurrent_probes = self.concurrency_spin.value()
            self._start_maximized = is_maximized

            if compact_rows != self._compact_rows:
                self.toggle_density()
            if config_collapsed != self._config_collapsed:
                self.toggle_config_panel()
            if lower_collapsed != self._lower_collapsed:
                self.toggle_lower_panel()
            self._show_p95_line = show_p95_line
            if hasattr(self, "p95_toggle_btn"):
                self.p95_toggle_btn.setChecked(show_p95_line)
            self.chart.set_show_p95_line(show_p95_line)
            self._chart_mode = chart_mode
            self._apply_table_selection_mode_for_chart()
            if hasattr(self, "chart_best_btn"):
                {"best": self.chart_best_btn, "worst": self.chart_worst_btn, "selected": self.chart_sel_btn}[chart_mode].setChecked(True)
            eff_cnt = len(self._get_effective_selected_hosts())
            self.chart.set_mode(chart_mode, self._mode_label_for(chart_mode, eff_cnt))
            if hasattr(self, "right_tabs"):
                self.right_tabs.setCurrentIndex(right_tab_index)

            if "window_width" in config and "window_height" in config and not is_maximized:
                try:
                    w = min(16384, int(config["window_width"]))
                    h = min(16384, int(config["window_height"]))
                    if w >= 760 and h >= 520:
                        self.resize(w, h)
                except (ValueError, TypeError, OverflowError):
                    pass
            if is_maximized and self.isVisible():
                self.showMaximized()
            for splitter_key, splitter in (
                ("vertical_splitter_sizes", self.vertical_splitter),
                ("lower_splitter_sizes", self.lower_splitter),
            ):
                if splitter_key in config and splitter is not None:
                    try:
                        sizes = [min(16384, int(s)) for s in config[splitter_key]]
                        if len(sizes) == 2 and all(s > 0 for s in sizes):
                            splitter.setSizes(sizes)
                    except (ValueError, TypeError, OverflowError):
                        pass

            self.apply_style()
            self.chart.set_dark(self._is_dark)
            self.chart.update()
        except (OSError, json.JSONDecodeError, OverflowError, TypeError, ValueError) as error:
            self.config_warning = str(error)

    # ------------------------------------------------------------------ Monitoring
    def toggle_monitoring(self):
        if self.is_monitoring:
            self.stop_monitoring()
            return

        try:
            self.hosts, duplicate_count = normalize_targets(self.host_entry.text())
        except ValueError as error:
            self._msg("Invalid Targets", str(error), QMessageBox.Warning)
            return

        if not self.hosts:
            self._msg("No Hosts", "Please enter at least one target host.", QMessageBox.Warning)
            return

        raw_hosts_input = self.host_entry.text()
        if "/" not in raw_hosts_input:
            self.host_entry.setText(", ".join(self.hosts))
        if duplicate_count:
            self._msg(
                "Duplicate Targets Removed",
                f"Monitoring each target once; removed {duplicate_count} duplicate entr{'y' if duplicate_count == 1 else 'ies'}.",
                QMessageBox.Information,
            )

        self.packet_size_bytes = self.packet_spin.value()
        self.ping_interval_seconds = self.interval_spin.value()
        self.graph_history_points = self.history_spin.value()
        self.timeout_seconds = self.timeout_spin.value()
        self.max_concurrent_probes = self.concurrency_spin.value()

        self.host_data.clear()
        self._host_items.clear()
        self._down_host_items.clear()
        self._pinned_hosts.clear()
        self._dirty_hosts.clear()
        self._host_metrics_cache.clear()
        self._last_down_signature = None
        self.table.setRowCount(0)
        self.down_table.setRowCount(0)
        self.chart.set_selected_hosts([])
        self.chart.set_data({}, self.graph_history_points)
        self._update_selection_state_and_ui(primary_host=None, refresh_chart=False)
        if hasattr(self, "inspector_panel"):
            self.inspector_panel.set_host(None, None)
        self.update_dns_pill(0)
        self._session_start_ts = time.monotonic()
        self._session_elapsed_secs = 0.0
        self._last_total_checks = 0
        self._last_rate_ts = self._session_start_ts
        self._probe_rate_pps = 0.0

        self._run_id += 1
        t = _theme_tokens(self._is_dark)
        text_color = QColor(t["text_main"])
        queued_color = QColor(t["text_muted"])
        mono_font = self._mono_font
        numeric_cols = {2, 3, 4, 5, 6, 7, 8, 9, 10}
        right_cols = {2, 3, 4, 5, 6, 7, 8, 9, 10, 12}
        self._updating_table_items = True
        self.table.setUpdatesEnabled(False)
        try:
            with QSignalBlocker(self.table):
                for host in self.hosts:
                    self.host_data[host] = create_host_record(host, self.graph_history_points)
                    row = self.table.rowCount()
                    self.table.insertRow(row)
                    values = [host, "Queued", "0/0", "—", "0%", "0", "—", "—", "—", "—", "—", "", "-"]
                    sort_vals = {
                        2: 0, 3: float("inf"), 4: 0.0, 5: 0,
                        6: float("inf"), 7: float("inf"), 8: float("inf"), 9: float("inf"), 10: float("inf"),
                    }
                    for col, value in enumerate(values):
                        item = SortableTableWidgetItem(str(value), numeric=col in numeric_cols, sort_value=sort_vals.get(col))
                        align = Qt.AlignCenter if col == 11 else (Qt.AlignRight if col in right_cols else Qt.AlignLeft)
                        item.setTextAlignment(align | Qt.AlignVCenter)
                        item.setForeground(queued_color if col == 1 else text_color)
                        if col in numeric_cols or col == 12:
                            item.setFont(mono_font)
                        if col == 0:
                            item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
                            item.setCheckState(Qt.Unchecked)
                            self._host_items[host] = item
                        self.table.setItem(row, col, item)
        finally:
            self._updating_table_items = False
            self.table.setUpdatesEnabled(True)

        self.is_monitoring = True
        self._stop_pending = False
        self._record_event("INFO", "SYSTEM", f"Started monitoring {len(self.hosts)} target(s) • interval={self.ping_interval_seconds}s")
        self._rebuild_events_table()
        self._events_dirty = False
        self._update_filter_chip_counts()
        if self.search_box.text().strip() or self._status_filter != "all":
            self.filter_table(self.search_box.text())
        else:
            self.host_count_label.setText(f"0 up / {len(self.host_data)} total")
        self.set_controls_enabled(False)
        self.apply_style()
        self._set_status_running()
        self._set_export_enabled(False)
        self.clear_btn.setEnabled(False)
        task = ProbeTask(
            run_id=self._run_id,
            targets=self.hosts,
            payload_size=self.packet_size_bytes,
            timeout=self.timeout_seconds,
            interval=self.ping_interval_seconds,
            max_concurrent=self.max_concurrent_probes,
            emit_individual=False,
        )
        if hasattr(task.signals, "batch_completed"):
            task.signals.batch_completed.connect(self._handle_probe_batch)
        else:
            task.signals.completed.connect(self._handle_probe_result)
        task.signals.finished.connect(self._handle_probe_task_finished)
        self.probe_task = task
        self.probe_pool.start(task)

    def stop_monitoring(self):
        if not self.is_monitoring:
            return
        self.is_monitoring = False
        self._stop_pending = True
        if self.probe_task is not None:
            self.probe_task.request_stop()
            self.set_controls_enabled(False)
            self.start_btn.setText("Stopping…")
            self.start_btn.setEnabled(False)
            self._set_status_stopping()
            self.footer_label.setText("Finishing current probes…")
        else:
            self._finalize_stop()

    def _finalize_stop(self):
        self._stop_pending = False
        self.probe_task = None
        if self._session_start_ts is not None:
            self._session_elapsed_secs = max(self._session_elapsed_secs, time.monotonic() - self._session_start_ts)
            self._session_start_ts = None
        self.set_controls_enabled(True)
        self.start_btn.setEnabled(True)
        self.apply_style()
        self._set_status_idle()
        self._set_export_enabled(bool(self.host_data))
        self.clear_btn.setEnabled(bool(self.host_data))
        if self.host_data:
            self._record_event("INFO", "SYSTEM", "Monitoring session stopped")
        self.refresh_dashboard()
        if self.host_data and self._confirm(
            "Export Report", "Monitoring stopped. Export performance report summary?"
        ):
            self.export_report_summary()

    @Slot(int)
    def _handle_probe_task_finished(self, run_id):
        if run_id != self._run_id:
            return
        self.probe_task = None
        if self._stop_pending:
            self._finalize_stop()
        elif self.is_monitoring:
            self.is_monitoring = False
            all_dns_failed = bool(
                self.host_data
                and all(d.get("last_status") == "DNS Error" for d in self.host_data.values())
            )
            self._finalize_stop()
            if all_dns_failed:
                self._msg(
                    "All Targets Unresolved",
                    "None of the configured hostnames could be resolved via DNS. Open the DNS Issues dialog to inspect details.",
                    QMessageBox.Warning,
                )
            else:
                self._msg(
                    "Probe Runner Stopped",
                    "The background probe runner stopped unexpectedly. You can start monitoring again.",
                    QMessageBox.Warning,
                )

    def _process_single_result(self, target: str, result: ProbeResult, update_table: bool = True, trigger_sort: bool = False, update_dns_badge: bool = True):
        if target not in self.host_data:
            return
        data = self.host_data[target]
        prev_status = data.get("last_status")
        prev_latency = data.get("last_latency")
        result, sequence, latency, latency_text = record_probe_result(
            data, result, max_log_entries=self.MAX_LOG_ENTRIES
        )
        status = result.status

        # Record high-signal state transitions into live event stream (rising-edge for spikes)
        if status == "DNS Error" and prev_status != "DNS Error":
            self._record_event("WARN", target, result.error or "DNS lookup failed")
        elif self._is_down_status(status) and not self._is_down_status(prev_status):
            self._record_event("ERR", target, f"Host down ({status})")
        elif status == "Connected" and self._is_down_status(prev_status):
            self._record_event("OK", target, f"Recovered ({latency:.1f} ms)")
            if latency is not None and latency >= 150.0:
                self._record_event("WARN", target, f"High latency spike: {latency:.1f} ms")
        elif status in ("Permission Denied", "Probe Error") and prev_status != status:
            self._record_event("ERR", target, result.error or status)
        elif status == "Connected" and latency is not None and latency >= 150.0 and (prev_latency is None or prev_latency < 150.0):
            self._record_event("WARN", target, f"High latency spike: {latency:.1f} ms")

        if update_table:
            if status == "DNS Error":
                data["had_dns_error"] = True
                self.remove_host_row(target)
                if update_dns_badge:
                    self.update_dns_pill()
            else:
                if data.get("had_dns_error"):
                    data["had_dns_error"] = False
                    if update_dns_badge:
                        self.update_dns_pill()
                self._dirty_hosts.add(target)
                self._host_metrics_cache.pop(target, None)
                loss_pct = (
                    round(((data["sent"] - data["received"]) / data["sent"]) * 100, 1)
                    if data["sent"] else None
                )
                row_values = (
                    target,
                    status,
                    f"{data['received']}/{data['sent']}",
                    latency_text,
                    f"{loss_pct}%" if loss_pct is not None else "n/a",
                    str(data["consecutive_fails"]),
                )
                sort_values = {
                    2: sequence,
                    3: latency if (status == "Connected" and latency is not None) else float("inf"),
                    4: loss_pct if loss_pct is not None else float("-1"),
                    5: data["consecutive_fails"],
                }
                self.update_row(target, row_values, trigger_sort=trigger_sort, sort_values=sort_values)

    @Slot(int, str, object)
    def _handle_probe_result(self, run_id, target, result):
        if run_id != self._run_id or (not self.is_monitoring and not getattr(self, "_stop_pending", False)):
            return
        self._process_single_result(target, result, update_table=True, trigger_sort=False)

    @Slot(int, list)
    def _handle_probe_batch(self, run_id, batch):
        if run_id != self._run_id or (not self.is_monitoring and not getattr(self, "_stop_pending", False)):
            return
        if not batch:
            return
        self.table.setUpdatesEnabled(False)
        try:
            for item in batch:
                if isinstance(item, (tuple, list)) and len(item) == 2:
                    self._process_single_result(
                        item[0], item[1], update_table=True, trigger_sort=False, update_dns_badge=False
                    )
        finally:
            self.table.setUpdatesEnabled(True)
        self.update_dns_pill()

    def set_controls_enabled(self, enabled):
        self.host_entry.setEnabled(enabled)
        self.import_btn.setEnabled(enabled)
        self.save_config_btn.setEnabled(enabled)
        self.packet_spin.setEnabled(enabled)
        self.interval_spin.setEnabled(enabled)
        self.timeout_spin.setEnabled(enabled)
        self.history_spin.setEnabled(enabled)
        self.concurrency_spin.setEnabled(enabled)

    def _is_host_in_table(self, host: str) -> bool:
        if host in self._host_items:
            return True
        for r in range(self.table.rowCount()):
            it = self.table.item(r, 0)
            if it and it.text() == host:
                return True
        return False

    @Slot(str)
    def remove_host_row(self, host: str):
        was_pinned = host in self._pinned_hosts
        self._pinned_hosts.pop(host, None)
        col0_item = self._host_items.pop(host, None)
        removed = False
        prev_guard = self._updating_table_items
        self._updating_table_items = True
        try:
            if col0_item is not None:
                row = col0_item.row()
                if row >= 0:
                    self.table.removeRow(row)
                    removed = True
            if not removed:
                for r in range(self.table.rowCount()):
                    it = self.table.item(r, 0)
                    if it and it.text() == host:
                        self.table.removeRow(r)
                        break
        finally:
            self._updating_table_items = prev_guard
        if was_pinned or self._chart_mode == "selected":
            self._update_selection_state_and_ui(refresh_chart=False)

    def on_table_header_clicked(self, col: int):
        header = self.table.horizontalHeader()
        if self._active_sort_col == col:
            order = (
                Qt.DescendingOrder
                if self._active_sort_order == Qt.AscendingOrder
                else Qt.AscendingOrder
            )
        else:
            order = Qt.DescendingOrder if col in (3, 4, 5, 6, 7, 8, 9, 10) else Qt.AscendingOrder
        self._active_sort_col = col
        self._active_sort_order = order
        header.setSortIndicatorShown(True)
        header.setSortIndicator(col, order)
        prev_guard = self._updating_table_items
        self._updating_table_items = True
        try:
            self.table.sortItems(col, order)
        finally:
            self._updating_table_items = prev_guard

    @Slot(str, object)
    def update_row(self, host, values, trigger_sort: bool = False, sort_values: dict | None = None):
        prev_guard = self._updating_table_items
        self._updating_table_items = True
        try:
            col0_item = self._host_items.get(host)
            dark = self._is_dark
            t = _theme_tokens(dark)
            text_color = QColor(t["text_main"])
            numeric_cols = {2, 3, 4, 5, 6, 7, 8, 9, 10}
            right_cols = {2, 3, 4, 5, 6, 7, 8, 9, 10, 12}
            if col0_item is None:
                # Re-insert row if host was previously removed (e.g. recovering from a DNS Error)
                row = self.table.rowCount()
                self.table.insertRow(row)
                col0_item = SortableTableWidgetItem(str(values[0]))
                col0_item.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
                col0_item.setForeground(text_color)
                col0_item.setFlags(col0_item.flags() | Qt.ItemIsUserCheckable)
                col0_item.setCheckState(Qt.Checked if host in self._pinned_hosts else Qt.Unchecked)
                self.table.setItem(row, 0, col0_item)
                self._host_items[host] = col0_item
            row = col0_item.row()
            if row < 0:
                return
            mono_font = self._mono_font

            for col, value in enumerate(values):
                val_str = str(value)
                sv = sort_values.get(col) if sort_values else None
                item = self.table.item(row, col)
                if item is None:
                    item = SortableTableWidgetItem(val_str, numeric=col in numeric_cols, sort_value=sv)
                    align = Qt.AlignCenter if col == 11 else (Qt.AlignRight if col in right_cols else Qt.AlignLeft)
                    item.setTextAlignment(align | Qt.AlignVCenter)
                    item.setForeground(text_color)
                    if col in numeric_cols or col == 12:
                        item.setFont(mono_font)
                    if col == 0:
                        item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
                        item.setCheckState(Qt.Checked if host in self._pinned_hosts else Qt.Unchecked)
                        self._host_items[host] = item
                    self.table.setItem(row, col, item)
                else:
                    if col == 0 and not (item.flags() & Qt.ItemIsUserCheckable):
                        item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
                        item.setCheckState(Qt.Checked if host in self._pinned_hosts else Qt.Unchecked)
                    if hasattr(item, "set_value"):
                        item.set_value(val_str, sort_value=sv)
                    else:
                        if sv is not None:
                            item.setData(Qt.UserRole, sv)
                        if item.text() != val_str:
                            item.setText(val_str)

                if col in (3, 4, 5, 10):
                    item.setForeground(self._semantic_cell_color(col, sv, t))

            status = str(values[1])
            status_item = self.table.item(row, 1)
            if status_item is not None:
                if status == "Connected":
                    status_item.setForeground(QColor(t["status_ok"]))
                elif status == "No ICMP Reply":
                    status_item.setForeground(QColor(t["status_warn"]))
                elif status in ("Queued", "Idle"):
                    status_item.setForeground(QColor(t["text_muted"]))
                else:
                    status_item.setForeground(QColor(t["status_err"]))
                status_item.setToolTip(self.host_data.get(host, {}).get("last_error") or "")

            self._apply_row_visibility(row)
        finally:
            self._updating_table_items = prev_guard

    def _is_host_degraded(self, data: dict, host: str | None = None) -> bool:
        if data.get("last_status") != "Connected":
            return False
        sent = data.get("sent", 0)
        recv = data.get("received", 0)
        if sent > 0 and recv < sent:
            return True
        last_lat = data.get("last_latency")
        if last_lat is not None and last_lat >= 150.0:
            return True
        if host is not None and host in self._host_metrics_cache:
            _p95, jit = self._host_metrics_cache[host]
            if jit is not None and jit >= 30.0:
                return True
            if last_lat is not None:
                return False
        valid = [float(v) for v in data.get("latencies", []) if v is not None and v >= 0]
        if valid and (valid[-1] >= 150.0 or calculate_rfc3550_jitter(valid) >= 30.0):
            return True
        return False

    def _row_matches_filter(self, row: int, query: str) -> bool:
        col0 = self.table.item(row, 0)
        col1 = self.table.item(row, 1)
        host = col0.text() if col0 else ""
        status = col1.text() if col1 else ""
        if query:
            if (query not in host.lower()) and (query not in status.lower()):
                return False
        mode = getattr(self, "_status_filter", "all")
        if mode == "all":
            return True
        data = self.host_data.get(host)
        if not data:
            return mode == "all"
        if mode == "online":
            return data.get("last_status") == "Connected"
        if mode == "degraded":
            return self._is_host_degraded(data, host)
        if mode == "down":
            return self._is_down_status(data.get("last_status"))
        return True

    def _apply_row_visibility(self, row: int):
        query = self.search_box.text().strip().lower()
        self.table.setRowHidden(row, not self._row_matches_filter(row, query))

    def _update_filter_chip_counts(self):
        if not hasattr(self, "filter_all_btn"):
            return
        total = 0
        online = 0
        degraded = 0
        down = 0
        for host, d in self.host_data.items():
            st = d.get("last_status")
            if st == "DNS Error":
                continue
            total += 1
            if st == "Connected":
                online += 1
                if self._is_host_degraded(d, host):
                    degraded += 1
            elif self._is_down_status(st):
                down += 1
        self.filter_all_btn.setText(f"All ({total})")
        self.filter_online_btn.setText(f"Online ({online})")
        self.filter_degraded_btn.setText(f"Degraded ({degraded})")
        self.filter_down_btn.setText(f"Down ({down})")

    def filter_table(self, text):
        query = text.strip().lower()
        visible_count = 0
        total_rows = self.table.rowCount()
        for row in range(total_rows):
            matches = self._row_matches_filter(row, query)
            self.table.setRowHidden(row, not matches)
            if matches:
                visible_count += 1

        if query or getattr(self, "_status_filter", "all") != "all":
            self.host_count_label.setText(f"Showing {visible_count} of {total_rows} targets")
        else:
            dns_issue_count = sum(1 for d in self.host_data.values() if d.get("last_status") == "DNS Error")
            up_count = sum(d.get("last_status") == "Connected" for d in self.host_data.values())
            if dns_issue_count > 0:
                self.host_count_label.setText(f"{up_count} up / {len(self.host_data) - dns_issue_count} monitored")
            else:
                self.host_count_label.setText(f"{up_count} up / {len(self.host_data)} total")

    def keyPressEvent(self, event):
        if event.matches(QKeySequence.Find):
            self.search_box.setFocus()
            self.search_box.selectAll()
            return
        if event.key() == Qt.Key_Escape and self.focusWidget() == self.search_box and self.search_box.text():
            self.search_box.clear()
            return
        if event.matches(QKeySequence.Copy):
            focused = self.focusWidget()
            if focused == self.table or (isinstance(focused, QWidget) and focused.parent() == self.table):
                self._copy_table_selection(self.table)
                return
            elif focused == self.down_table or (isinstance(focused, QWidget) and focused.parent() == self.down_table):
                self._copy_table_selection(self.down_table)
                return
            elif focused == self.events_table or (isinstance(focused, QWidget) and focused.parent() == self.events_table):
                self._copy_table_selection(self.events_table)
                return
        super().keyPressEvent(event)

    def _copy_table_selection(self, table: QTableWidget):
        selected_ranges = table.selectedRanges()
        if not selected_ranges:
            current_row = table.currentRow()
            if current_row >= 0:
                row_vals = [
                    table.item(current_row, c).text() if table.item(current_row, c) else ""
                    for c in range(table.columnCount())
                ]
                QApplication.clipboard().setText("\t".join(row_vals))
            return
        lines = []
        for r_range in selected_ranges:
            for r in range(r_range.topRow(), r_range.bottomRow() + 1):
                if table.isRowHidden(r):
                    continue
                row_vals = [
                    table.item(r, c).text() if table.item(r, c) else ""
                    for c in range(r_range.leftColumn(), r_range.rightColumn() + 1)
                ]
                lines.append("\t".join(row_vals))
        if lines:
            QApplication.clipboard().setText("\n".join(lines))

    def _show_host_table_context_menu(self, table: QTableWidget, pos):
        item = table.itemAt(pos)
        if not item:
            return
        row = item.row()
        host_item = table.item(row, 0)
        host = host_item.text().strip() if host_item else ""
        row_hosts = self._get_table_selected_hosts(table)
        target_hosts = row_hosts if (host in row_hosts and len(row_hosts) > 1) else ([host] if host else [])

        menu = QMenu(self)
        pin_act = None
        unpin_act = None
        plot_sel_act = None
        clear_sel_act = None
        if target_hosts:
            label_target = f"{len(target_hosts)} Rows" if len(target_hosts) > 1 else host
            if any(h not in self._pinned_hosts for h in target_hosts):
                pin_act = menu.addAction(f"Add to Selected Trace ({label_target})")
            if any(h in self._pinned_hosts for h in target_hosts):
                unpin_act = menu.addAction(f"Remove from Selected Trace ({label_target})")
            plot_sel_act = menu.addAction(f"Switch to Selected Trace ({label_target})")
        if self._pinned_hosts or self._get_effective_selected_hosts():
            clear_sel_act = menu.addAction("Clear All Trace Selections")
        if any((pin_act, unpin_act, plot_sel_act, clear_sel_act)):
            menu.addSeparator()

        copy_host_act = menu.addAction(f"Copy Host ({host})")
        copy_row_act = menu.addAction("Copy Selected Rows (TSV)")
        menu.addSeparator()
        inspect_act = menu.addAction("Inspect Telemetry Details")
        action = menu.exec(table.viewport().mapToGlobal(pos))
        if action is None:
            return
        if action == pin_act:
            self._set_rows_pinned(target_hosts, True)
        elif action == unpin_act:
            self._set_rows_pinned(target_hosts, False)
        elif action == plot_sel_act:
            self._set_rows_pinned(target_hosts, True)
            self.chart_sel_btn.setChecked(True)
            self._set_chart_mode("selected")
        elif action == clear_sel_act:
            self.clear_trace_selection()
        elif action == copy_host_act:
            QApplication.clipboard().setText(host)
        elif action == copy_row_act:
            self._copy_table_selection(table)
        elif action == inspect_act:
            data = self.host_data.get(host)
            if data:
                dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
                dlg.exec()

    def _show_table_context_menu(self, pos):
        self._show_host_table_context_menu(self.table, pos)

    def _show_down_table_context_menu(self, pos):
        self._show_host_table_context_menu(self.down_table, pos)

    def on_table_double_click(self, index):
        row = index.row()
        host_item = self.table.item(row, 0)
        if host_item:
            host = host_item.text()
            data = self.host_data.get(host)
            if data:
                dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
                dlg.exec()

    def on_down_table_double_click(self, index):
        row = index.row()
        host_item = self.down_table.item(row, 0)
        if host_item:
            host = host_item.text()
            data = self.host_data.get(host)
            if data:
                dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
                dlg.exec()

    def on_events_table_double_click(self, index):
        row = index.row()
        host_item = self.events_table.item(row, 2)
        if host_item:
            host = host_item.text()
            data = self.host_data.get(host)
            if data:
                dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
                dlg.exec()

    def update_dns_pill(self, count: int | None = None):
        if count is None:
            count = sum(
                1 for data in self.host_data.values()
                if data.get("last_status") == "DNS Error"
            )
        self._dns_error_count = count
        if not hasattr(self, "dns_issues_btn"):
            return
        dark = self._is_dark
        t = _theme_tokens(dark)
        if count == 0:
            self.dns_issues_btn.setText("0 DNS Issues")
            self.dns_issues_btn.setStyleSheet(f"""
                QPushButton#dnsIssuesBtn {{
                    background-color: {t["bg_elevated"]};
                    color: {t["text_muted"]};
                    border: 1px solid {t["border_subtle"]};
                    border-radius: 6px;
                    padding: 3px 12px;
                    font-size: 11px;
                    font-weight: 500;
                    font-family: "Segoe UI", system-ui, sans-serif;
                }}
                QPushButton#dnsIssuesBtn:hover {{
                    background-color: {t["bg_hover"]};
                    color: {t["text_main"]};
                    border-color: {t["border_highlight"]};
                }}
                QPushButton#dnsIssuesBtn:pressed {{
                    background-color: {t["bg_pressed"]};
                }}
                QPushButton#dnsIssuesBtn:focus {{
                    border: 2px solid {t["border_focus"]};
                }}
            """)
        else:
            self.dns_issues_btn.setText(f"⚠ {count} DNS Issue{'s' if count != 1 else ''}")
            bg = "rgba(251, 191, 36, 0.14)" if dark else "#fef3c7"
            bg_hov = "rgba(251, 191, 36, 0.24)" if dark else "#fde68a"
            bd = "rgba(251, 191, 36, 0.42)" if dark else "#f59e0b"
            self.dns_issues_btn.setStyleSheet(f"""
                QPushButton#dnsIssuesBtn {{
                    background-color: {bg};
                    color: {t["status_warn"]};
                    border: 1px solid {bd};
                    border-radius: 6px;
                    padding: 3px 12px;
                    font-size: 11px;
                    font-weight: 700;
                    font-family: "Segoe UI", system-ui, sans-serif;
                }}
                QPushButton#dnsIssuesBtn:hover {{
                    background-color: {bg_hov};
                    border: 1px solid {t["status_warn"]};
                }}
                QPushButton#dnsIssuesBtn:focus {{
                    border: 2px solid {t["border_focus"]};
                }}
            """)

    def open_dns_issues_dialog(self):
        dns_issues = [
            (host, data)
            for host, data in self.host_data.items()
            if data.get("last_status") == "DNS Error"
        ]
        dlg = DNSIssuesDialog(dns_issues, dark=self._is_dark, parent=self)
        dlg.exec()

    def clear_history(self):
        if self.is_monitoring or not self.host_data:
            return
        if not self._confirm("Clear History", "Remove all monitoring data and history?"):
            return
        self.host_data.clear()
        self._host_items.clear()
        self._down_host_items.clear()
        self._pinned_hosts.clear()
        self._dirty_hosts.clear()
        self._host_metrics_cache.clear()
        self._last_down_signature = None
        self._active_sort_col = None
        self._active_sort_order = Qt.AscendingOrder
        self._session_start_ts = None
        self._session_elapsed_secs = 0.0
        self._last_total_checks = 0
        self._last_rate_ts = None
        self._probe_rate_pps = 0.0
        self.table.horizontalHeader().setSortIndicatorShown(False)
        self.table.setRowCount(0)
        self.down_table.setRowCount(0)
        self.host_count_label.setText("0 up / 0 total")
        self.down_summary_label.setText("No targets monitored")
        t = _theme_tokens(self._is_dark)
        self.down_summary_label.setStyleSheet(
            f"color: {t['status_ok']}; font-weight: 600; background: transparent;"
        )
        self.chart.set_selected_hosts([])
        self.chart.set_data({}, self.graph_history_points)
        self._update_selection_state_and_ui(primary_host=None, refresh_chart=False)
        if hasattr(self, "inspector_panel"):
            self.inspector_panel.set_host(None, None)
        self._event_log.clear()
        self._events_dirty = False
        if hasattr(self, "events_table"):
            self._rebuild_events_table()
        if hasattr(self, "right_tabs"):
            self.right_tabs.setTabText(0, "No Reply (0)")
        self._update_filter_chip_counts()
        self.update_dns_pill(0)
        self._set_export_enabled(False)
        self.clear_btn.setEnabled(False)
        self.update_footer_stats()

    def _sync_extended_table_columns(self):
        """Sync computed columns (Min, Avg, Max, P95, Jitter, Trend, Last Down) in batches."""
        if not self.host_data:
            return
        targets_to_sync = list(self._dirty_hosts) if self._dirty_hosts else []
        if not targets_to_sync:
            # Ensure pre-populated host_data (e.g., unit tests setting host_data directly) still syncs
            for host, item in self._host_items.items():
                if item.row() >= 0 and self.table.item(item.row(), 6) is None:
                    targets_to_sync.append(host)
        if not targets_to_sync:
            return
        self._dirty_hosts.clear()

        t = _theme_tokens(self._is_dark)
        text_color = QColor(t["text_main"])
        mono_font = self._mono_font

        self.table.setUpdatesEnabled(False)
        try:
            for host in targets_to_sync:
                data = self.host_data.get(host)
                col0 = self._host_items.get(host)
                if not data or col0 is None or col0.row() < 0:
                    continue
                row = col0.row()
                _sent, _recv, _loss, min_lat, max_lat, avg_lat = compute_host_stats(data)
                valid = [float(v) for v in data.get("latencies", []) if v is not None and v >= 0]
                if min_lat is not None and valid:
                    p95_val = calculate_percentile(valid, 95.0)
                    jit_val = calculate_rfc3550_jitter(valid)
                    self._host_metrics_cache[host] = (float(p95_val), float(jit_val))
                    ext_vals = {
                        6: (f"{min_lat:.1f} ms", float(min_lat)),
                        7: (f"{avg_lat:.1f} ms", float(avg_lat)),
                        8: (f"{max_lat:.1f} ms", float(max_lat)),
                        9: (f"{p95_val:.1f} ms", float(p95_val)),
                        10: (f"{jit_val:.1f} ms", float(jit_val)),
                    }
                elif min_lat is not None:
                    self._host_metrics_cache[host] = (None, None)
                    ext_vals = {
                        6: (f"{min_lat:.1f} ms", float(min_lat)),
                        7: (f"{avg_lat:.1f} ms", float(avg_lat)),
                        8: (f"{max_lat:.1f} ms", float(max_lat)),
                        9: ("—", float("inf")),
                        10: ("—", float("inf")),
                    }
                else:
                    self._host_metrics_cache[host] = (None, None)
                    ext_vals = {c: ("—", float("inf")) for c in (6, 7, 8, 9, 10)}

                for col, (txt, sv) in ext_vals.items():
                    cell = self.table.item(row, col)
                    if cell is None:
                        cell = SortableTableWidgetItem(txt, numeric=True, sort_value=sv)
                        cell.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                        cell.setFont(mono_font)
                        self.table.setItem(row, col, cell)
                    else:
                        if hasattr(cell, "set_value"):
                            cell.set_value(txt, sort_value=sv)
                        else:
                            cell.setData(Qt.UserRole, sv)
                            cell.setText(txt)
                    cell.setForeground(self._semantic_cell_color(col, sv, t) if col == 10 else text_color)

                # Col 11: Sparkline payload
                spark_item = self.table.item(row, 11)
                if spark_item is None:
                    spark_item = SortableTableWidgetItem("")
                    spark_item.setTextAlignment(Qt.AlignCenter)
                    self.table.setItem(row, 11, spark_item)
                spark_item.setData(Qt.UserRole + 1, list(data.get("latencies", [])))
                spark_item.setData(Qt.UserRole + 2, data.get("last_status") or "")

                # Col 12: Last Down
                last_down = str(data.get("last_down_time") or "-")
                down_item = self.table.item(row, 12)
                if down_item is None:
                    down_item = SortableTableWidgetItem(last_down)
                    down_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                    down_item.setFont(mono_font)
                    self.table.setItem(row, 12, down_item)
                else:
                    down_item.setText(last_down)
                down_item.setForeground(QColor(t["status_warn"]) if last_down != "-" else QColor(t["text_muted"]))
        finally:
            self.table.setUpdatesEnabled(True)

    def refresh_dashboard(self):
        if not self.host_data:
            if self._events_dirty and hasattr(self, "events_table"):
                self._events_dirty = False
                self._rebuild_events_table()
            self.chart.set_data({}, self.graph_history_points, total_candidates=0)
            self._update_filter_chip_counts()
            self.update_footer_stats()
            self.update_dns_pill(0)
            return

        dns_issue_count = sum(
            1 for data in self.host_data.values()
            if data.get("last_status") == "DNS Error"
        )
        if dns_issue_count > 0:
            for host, data in list(self.host_data.items()):
                if data.get("last_status") == "DNS Error" and (host in self._host_items or self._is_host_in_table(host)):
                    self.remove_host_row(host)

        self._sync_extended_table_columns()

        # Periodic controlled table re-sort (at most once per second, never on raw packet updates)
        if self._active_sort_col is not None:
            prev_guard = self._updating_table_items
            self._updating_table_items = True
            try:
                self.table.sortItems(self._active_sort_col, self._active_sort_order)
            finally:
                self._updating_table_items = prev_guard

        self._update_filter_chip_counts()
        up_count = sum(data.get("last_status") == "Connected" for data in self.host_data.values())
        monitored_count = len(self.host_data) - dns_issue_count
        if self.search_box.text().strip() or self._status_filter != "all":
            self.filter_table(self.search_box.text())
        elif dns_issue_count > 0:
            self.host_count_label.setText(f"{up_count} up / {monitored_count} monitored")
        else:
            self.host_count_label.setText(f"{up_count} up / {len(self.host_data)} total")

        # Live telemetry chart according to selected mode ("best", "worst", "selected")
        active_candidates: list[tuple[str, dict]] = []
        candidate_count = 0
        for host, data in self.host_data.items():
            if data.get("last_status") == "DNS Error":
                continue
            candidate_count += 1
            if data.get("last_status") in ("Connected", "No ICMP Reply", "Unreachable"):
                active_candidates.append((host, data))

        chart_targets: dict[str, dict] = {}
        if self._chart_mode == "worst":
            for host, data in rank_worst_hosts(active_candidates, LatencyChart.MAX_HOSTS):
                chart_targets[host] = data
            self.chart.set_data(
                chart_targets,
                self.graph_history_points,
                total_candidates=candidate_count,
                max_hosts=LatencyChart.MAX_HOSTS,
            )
        elif self._chart_mode == "selected":
            selected_hosts = self._get_effective_selected_hosts()
            for sel in selected_hosts:
                if sel in self.host_data and self.host_data[sel].get("last_status") != "DNS Error":
                    chart_targets[sel] = self.host_data[sel]
            self.chart.set_mode_label(self._mode_label_for("selected", len(selected_hosts)))
            self.chart.set_data(
                chart_targets,
                self.graph_history_points,
                total_candidates=len(chart_targets),
                max_hosts=LatencyChart.MAX_SELECTED_HOSTS,
            )
        else:
            for host, data in rank_best_hosts(active_candidates, LatencyChart.MAX_HOSTS):
                chart_targets[host] = data
            self.chart.set_data(
                chart_targets,
                self.graph_history_points,
                total_candidates=candidate_count,
                max_hosts=LatencyChart.MAX_HOSTS,
            )

        # Keep embedded inspector live
        if hasattr(self, "inspector_panel") and self.inspector_panel._host:
            sel_data = self.host_data.get(self.inspector_panel._host)
            if sel_data:
                self.inspector_panel.refresh(sel_data)

        if self._events_dirty and hasattr(self, "events_table"):
            self._rebuild_events_table()
            self._events_dirty = False

        self.update_dns_pill(dns_issue_count)
        pending_count = sum(
            1 for data in self.host_data.values()
            if data.get("checks", data.get("sent", 0)) == 0 and data.get("last_status") != "DNS Error"
        )
        down_hosts = [
            (host, data)
            for host, data in self.host_data.items()
            if self._is_down_status(data.get("last_status"))
        ]
        if hasattr(self, "right_tabs"):
            self.right_tabs.setTabText(0, f"No Reply ({len(down_hosts)})")
        probe_issue_signature = tuple(
            (host, data.get("last_status"))
            for host, data in self.host_data.items()
            if data.get("last_status") in {"DNS Error", "Permission Denied", "Probe Error"}
        )
        signature = (
            tuple(
                (
                    host,
                    data.get("last_status"),
                    data.get("consecutive_fails", 0),
                    data.get("last_down_time", "-"),
                    data.get("last_error"),
                )
                for host, data in down_hosts
            ),
            pending_count,
            probe_issue_signature,
        )
        if signature != self._last_down_signature:
            self._last_down_signature = signature
            dark = self._is_dark
            t = _theme_tokens(dark)
            probe_issues = len(probe_issue_signature)
            summary_parts = []
            if down_hosts:
                summary_parts.append(f"{len(down_hosts)} of {len(self.host_data)} down")
            if probe_issues:
                summary_parts.append(f"{probe_issues} DNS/probe issue(s)")
            if pending_count:
                summary_parts.append(f"{pending_count} awaiting first result")

            if summary_parts:
                self.down_summary_label.setText(" · ".join(summary_parts))
                if down_hosts:
                    color = t["status_err"]
                elif probe_issues:
                    color = t["status_warn"]
                else:
                    color = t["text_muted"]
                self.down_summary_label.setStyleSheet(
                    f"color: {color}; font-weight: 600; background: transparent;"
                )
            else:
                self.down_summary_label.setText("No current ICMP failures")
                self.down_summary_label.setStyleSheet(
                    f"color: {t['status_ok']}; font-weight: 600; background: transparent;"
                )

            # In-place down table row synchronization with sorting suspended to prevent mid-loop row shifts
            was_sorting = self.down_table.isSortingEnabled()
            prev_guard = self._updating_table_items
            self._updating_table_items = True
            self.down_table.setSortingEnabled(False)
            self.down_table.setUpdatesEnabled(False)
            try:
                with QSignalBlocker(self.down_table):
                    current_down_hosts = {h for h, _ in down_hosts}
                    for host in list(self._down_host_items.keys()):
                        if host not in current_down_hosts:
                            item = self._down_host_items.pop(host, None)
                            if item:
                                r = item.row()
                                if r >= 0:
                                    self.down_table.removeRow(r)

                    if down_hosts:
                        text_color = QColor(t["text_main"])
                        mono_font = self._mono_font
                        for host, data in down_hosts:
                            sent = data["sent"]
                            received = data["received"]
                            loss = round(((sent - received) / sent) * 100, 1) if sent else None
                            detail = data.get("last_error") or "ICMP Timeout"
                            values = [
                                host,
                                data.get("last_status", "Down"),
                                data.get("consecutive_fails", 0),
                                f"{loss}%" if loss is not None else "n/a",
                                data.get("last_down_time", "-"),
                                detail,
                            ]
                            sort_values = {
                                2: float(data.get("consecutive_fails", 0)),
                                3: float(loss if loss is not None else -1),
                            }
                            col0 = self._down_host_items.get(host)
                            if col0 is None or col0.row() < 0:
                                row = self.down_table.rowCount()
                                self.down_table.insertRow(row)
                                for col, value in enumerate(values):
                                    sv = sort_values.get(col)
                                    item = SortableTableWidgetItem(str(value), numeric=col in (2, 3), sort_value=sv)
                                    item.setTextAlignment((Qt.AlignRight if col in (2, 3) else Qt.AlignLeft) | Qt.AlignVCenter)
                                    item.setForeground(text_color)
                                    if col in (2, 3):
                                        item.setFont(mono_font)
                                    if col == 0:
                                        item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
                                        item.setCheckState(Qt.Checked if host in self._pinned_hosts else Qt.Unchecked)
                                        self._down_host_items[host] = item
                                    self.down_table.setItem(row, col, item)
                            else:
                                row = col0.row()
                                for col, value in enumerate(values):
                                    sv = sort_values.get(col)
                                    item = self.down_table.item(row, col)
                                    if item and hasattr(item, "set_value"):
                                        item.set_value(str(value), sort_value=sv)
                                    elif item:
                                        item.setText(str(value))
                            status_col_item = self.down_table.item(row, 1)
                            if status_col_item is not None:
                                status_val = str(values[1])
                                if status_val == "No ICMP Reply":
                                    status_col_item.setForeground(QColor(t["status_warn"]))
                                else:
                                    status_col_item.setForeground(QColor(t["status_err"]))
            finally:
                self._updating_table_items = prev_guard
                self.down_table.setUpdatesEnabled(True)
                self.down_table.setSortingEnabled(was_sorting)
            if self._chart_mode == "selected" and self._pinned_hosts:
                self._sync_row_selection_from_pinned(self.down_table)
        self.update_footer_stats()

    def update_footer_stats(self):
        if not self.host_data:
            self.footer_label.setText("No targets yet • Ready")
            self.card_fleet.set_data("0 Targets", "Awaiting start")
            self.card_reachability.set_data("100%", "0 up · 0 degraded")
            self.card_latency.set_data("—", "Min / Max —")
            self.card_p95_jitter.set_data("—", "Jitter — ms")
            self.card_loss.set_data("0.0%", "0 dropped / 0 sent")
            self.card_session.set_data("00:00:00", "0.0 probes/s")
            return

        total_hosts = len(self.host_data)
        dns_issue_count = sum(d.get("last_status") == "DNS Error" for d in self.host_data.values())
        monitored_hosts = total_hosts - dns_issue_count
        up_count = sum(data.get("last_status") == "Connected" for data in self.host_data.values())
        down_count = sum(self._is_down_status(d.get("last_status")) for d in self.host_data.values())
        degraded_count = sum(
            1 for host, d in self.host_data.items()
            if d.get("last_status") != "DNS Error" and self._is_host_degraded(d, host)
        )
        reachability_pct = round((up_count / monitored_hosts * 100), 1) if monitored_hosts else 0.0

        total_sent = sum(d["sent"] for d in self.host_data.values())
        total_recv = sum(d["received"] for d in self.host_data.values())
        total_checks = sum(d.get("checks", d["sent"]) for d in self.host_data.values())
        overall_loss = ((total_sent - total_recv) / total_sent * 100) if total_sent else None

        latency_sum = sum(d.get("latency_sum", 0.0) for d in self.host_data.values())
        latency_cnt = sum(d.get("latency_count", 0) for d in self.host_data.values())
        p95_samples: list[float] = []
        host_jitters: list[float] = []
        for host, d in self.host_data.items():
            cached = self._host_metrics_cache.get(host)
            if cached is not None:
                p95_c, jit_c = cached
                if p95_c is not None:
                    p95_samples.append(p95_c)
                if jit_c is not None:
                    host_jitters.append(jit_c)
            else:
                last_lat = d.get("last_latency")
                if last_lat is not None and last_lat >= 0:
                    p95_samples.append(float(last_lat))
                else:
                    lats = d.get("latencies")
                    if lats:
                        valid_h = [float(v) for v in lats if v is not None and v >= 0]
                        if valid_h:
                            p95_samples.append(valid_h[-1])
                            if len(valid_h) >= 2:
                                host_jitters.append(calculate_rfc3550_jitter(valid_h))

        if latency_cnt:
            avg_lat_str = f"{latency_sum / latency_cnt:.2f} ms"
            minima = [d["min_latency"] for d in self.host_data.values() if d.get("min_latency") is not None]
            maxima = [d["max_latency"] for d in self.host_data.values() if d.get("max_latency") is not None]
            lat_sub = f"Min {min(minima):.1f} / Max {max(maxima):.1f} ms" if minima and maxima else f"{latency_cnt} samples"
        else:
            avg_lat_str = "—"
            lat_sub = "Min / Max —"

        if p95_samples:
            p95_global = calculate_percentile(p95_samples, 95.0)
            avg_jitter = (sum(host_jitters) / len(host_jitters)) if host_jitters else 0.0
            self.card_p95_jitter.set_data(f"{p95_global:.1f} ms", f"Avg jitter {avg_jitter:.2f} ms")
        else:
            self.card_p95_jitter.set_data("—", "Jitter — ms")

        if dns_issue_count > 0:
            self.card_fleet.set_data(f"{monitored_hosts} Monitored", f"{up_count} online / {dns_issue_count} DNS failures")
        else:
            self.card_fleet.set_data(f"{total_hosts} Targets", f"{up_count} online / {down_count} down")
        self.card_reachability.set_data(f"{reachability_pct}%", f"{up_count} up · {degraded_count} degraded")
        self.card_latency.set_data(avg_lat_str, lat_sub)
        loss_str = f"{overall_loss:.1f}%" if overall_loss is not None else "0.0%"
        self.card_loss.set_data(loss_str, f"{total_sent - total_recv} dropped / {total_sent} sent")

        now = time.monotonic()
        if self.is_monitoring and self._session_start_ts is not None:
            elapsed = max(0.0, now - self._session_start_ts)
            self._session_elapsed_secs = elapsed
        else:
            elapsed = self._session_elapsed_secs
        if self._last_rate_ts is not None and (now - self._last_rate_ts) >= 0.4:
            dt = now - self._last_rate_ts
            delta_checks = max(0, total_checks - self._last_total_checks)
            if self.is_monitoring:
                self._probe_rate_pps = delta_checks / dt
            self._last_rate_ts = now
            self._last_total_checks = total_checks
        hrs, rem = divmod(int(elapsed), 3600)
        mins, secs = divmod(rem, 60)
        self.card_session.set_data(f"{hrs:02d}:{mins:02d}:{secs:02d}", f"{self._probe_rate_pps:.1f} probes/s")

        no_reply = sum(
            self._is_down_status(d.get("last_status")) for d in self.host_data.values()
        )
        probe_issues = sum(
            d.get("last_status") in {"DNS Error", "Permission Denied", "Probe Error"}
            for d in self.host_data.values()
        )
        state = "Waiting for first results" if self.is_monitoring and not total_sent else (
            "Monitoring" if self.is_monitoring else "Stopped"
        )
        self.footer_label.setText(
            f"{len(self.host_data)} targets  |  ICMP loss: {overall_loss:.1f}%" if overall_loss is not None else
            f"{len(self.host_data)} targets  |  ICMP loss: n/a"
        )
        self.footer_label.setText(
            self.footer_label.text()
            + f"  |  Degraded: {degraded_count}  |  No reply: {no_reply}  |  DNS/probe issues: {probe_issues}  |  {state}"
        )

    # ------------------------------------------------------------------ Export
    def _snapshot_host_data(self) -> dict:
        snapshot = {}
        for host, data in self.host_data.items():
            copied = dict(data)
            if "latencies" in copied:
                copied["latencies"] = list(copied["latencies"])
            if "timeline_stats" in copied:
                copied["timeline_stats"] = list(copied["timeline_stats"])
            if "log_rows" in copied:
                copied["log_rows"] = list(copied["log_rows"])
            snapshot[host] = copied
        return snapshot

    def export_report_summary(self):
        if not self.host_data:
            self._msg("No Data", "No monitoring data available for export.", QMessageBox.Warning)
            return

        file_path = self._open_file_dialog(
            "Export Summary Report",
            "Text Files (*.txt);;All Files (*)",
            save=True,
            default_name=f"network_report_{time.strftime('%Y%m%d_%H%M%S')}.txt",
            default_suffix="txt",
        )
        if not file_path:
            return

        data_snapshot = self._snapshot_host_data()
        try:
            write_summary_txt(data_snapshot, file_path, is_monitoring=self.is_monitoring)
            self._msg("Success", f"Report successfully exported to:\n{file_path}")
        except Exception as e:
            self._msg("Error", f"Failed to write report:\n{str(e)}", QMessageBox.Critical)

    def export_report_xlsx(self):
        if not self.host_data:
            self._msg("No Data", "No monitoring data available for export.", QMessageBox.Warning)
            return

        try:
            import openpyxl  # noqa: F401
        except ImportError:
            self._msg(
                "XLSX Export Unavailable",
                "Install the project dependencies to enable Excel export:\n"
                "python -m pip install -r requirements.txt",
                QMessageBox.Warning,
            )
            return

        file_path = self._open_file_dialog(
            "Export Excel Workbook",
            "Excel Workbooks (*.xlsx);;All Files (*)",
            save=True,
            default_name=f"network_report_{time.strftime('%Y%m%d_%H%M%S')}.xlsx",
            default_suffix="xlsx",
        )
        if not file_path:
            return

        data_snapshot = self._snapshot_host_data()
        try:
            write_xlsx_report(data_snapshot, file_path, is_monitoring=self.is_monitoring)
            self._msg("Success", f"Excel workbook successfully exported to:\n{file_path}")
        except Exception as e:
            self._msg("Error", f"Failed to write Excel workbook:\n{e}", QMessageBox.Critical)

    def export_report_csv(self):
        if not self.host_data:
            self._msg("No Data", "No monitoring data available for export.", QMessageBox.Warning)
            return

        file_path = self._open_file_dialog(
            "Export CSV Report",
            "CSV Files (*.csv);;All Files (*)",
            save=True,
            default_name=f"network_report_{time.strftime('%Y%m%d_%H%M%S')}.csv",
            default_suffix="csv",
        )
        if not file_path:
            return

        data_snapshot = self._snapshot_host_data()
        try:
            write_csv_report(data_snapshot, file_path)
            self._msg("Success", f"CSV successfully exported to:\n{file_path}")
        except Exception as e:
            self._msg("Error", f"Failed to write CSV:\n{str(e)}", QMessageBox.Critical)

    def closeEvent(self, event):
        self.is_monitoring = False
        self._stop_pending = False
        self._run_id += 1
        self.timer.stop()
        if self.probe_task is not None:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", RuntimeWarning)
                for sig_name, slot in (
                    ("batch_completed", self._handle_probe_batch),
                    ("completed", self._handle_probe_result),
                    ("finished", self._handle_probe_task_finished),
                ):
                    sig = getattr(self.probe_task.signals, sig_name, None)
                    if sig is not None:
                        try:
                            sig.disconnect(slot)
                        except (RuntimeError, TypeError):
                            pass
            self.probe_task.request_stop()
            self.probe_task = None
        self.probe_pool.clear()
        self.probe_pool.waitForDone(int((self.timeout_seconds + 2) * 1000))
        event.accept()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    app = QApplication(sys.argv)
    app.setApplicationName("Ping Check Enhanced")
    app.setFont(QFont("Segoe UI", 9))

    try:
        signal.signal(signal.SIGINT, lambda *_args: app.quit())
    except (ValueError, OSError):
        pass

    window = PingMonitorApp()
    if window._start_maximized:
        window.showMaximized()
    else:
        window.show()
    window.raise_()
    window.activateWindow()
    if window.config_warning:
        QTimer.singleShot(
            0,
            lambda warning=window.config_warning: window._msg(
                "Config Not Loaded", f"Using defaults because the config could not be loaded:\n{warning}",
                QMessageBox.Warning,
            ),
        )
    try:
        exit_code = app.exec()
    except KeyboardInterrupt:
        exit_code = 0
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
