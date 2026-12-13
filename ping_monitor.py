#!/usr/bin/env python3
"""
Ping Check Enhanced - Multi-Host Network Monitor (Pure PySide6)
Professional Desktop Edition
"""

import csv
import json
import math
import os
import re
import sys
import tempfile
import time
from pathlib import Path

from PySide6.QtCore import Qt, Slot, QSize, QTimer, QPointF, QRectF, QThreadPool
from PySide6.QtGui import (
    QBrush, QColor, QFont, QIcon, QPainter, QPen,
    QLinearGradient, QPainterPath, QPixmap, QPolygonF, QFontDatabase, QKeySequence,
)
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QLabel, QVBoxLayout, QHBoxLayout,
    QGridLayout, QSplitter, QFileDialog, QAbstractItemView, QHeaderView,
    QTableWidget, QTableWidgetItem, QLineEdit, QDialog, QTextEdit,
    QPushButton, QSpinBox, QDoubleSpinBox, QFrame, QMessageBox, QMenu,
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
    calculate_rfc3550_jitter,
    normalize_targets,
)


_NUMERIC_RE = re.compile(r"[^0-9.+-]")


def _theme_tokens(dark: bool) -> dict[str, str]:
    """Return WCAG 2.1 AA compliant surface, text, border, and status color tokens."""
    if dark:
        return {
            "bg_main": "#15171e",
            "bg_card": "#1c1f28",
            "bg_elevated": "#242834",
            "bg_hover": "#2d3242",
            "bg_pressed": "#1a1d26",
            "bg_input": "#191c25",
            "bg_table": "#181a23",
            "bg_table_alt": "#1c1f2a",
            "header_bg": "#212530",
            "text_main": "#f7f8f8",
            "text_muted": "#9ba1ab",
            "text_caption": "#949ba6",
            "border_subtle": "rgba(255, 255, 255, 0.09)",
            "border_highlight": "rgba(255, 255, 255, 0.22)",
            "border_focus": "#7c87f2",
            "grid": "rgba(255, 255, 255, 0.05)",
            "status_ok": "#34d399",
            "status_warn": "#fbbf24",
            "status_err": "#fb7185",
            "log_bg": "#0c0e14",
            "log_fg": "#57c1ff",
            "row_hover": "rgba(255, 255, 255, 0.05)",
            "row_selected": "rgba(94, 106, 210, 0.28)",
            "disabled_bg": "#181a22",
            "disabled_fg": "#838b99",
            "scroll_handle": "#2d3242",
            "scroll_hover": "#434a60",
            "accent": "#5e6ad2",
            "accent_hover": "#717ce0",
            "accent_pressed": "#4a55b8",
        }
    return {
        "bg_main": "#f8f9fa",
        "bg_card": "#ffffff",
        "bg_elevated": "#f1f3f5",
        "bg_hover": "#e5e7eb",
        "bg_pressed": "#d8dde4",
        "bg_input": "#ffffff",
        "bg_table": "#ffffff",
        "bg_table_alt": "#f8fafc",
        "header_bg": "#f1f5f9",
        "text_main": "#191a1b",
        "text_muted": "#525a62",
        "text_caption": "#5c646b",
        "border_subtle": "rgba(15, 23, 42, 0.10)",
        "border_highlight": "rgba(15, 23, 42, 0.22)",
        "border_focus": "#4f56c0",
        "grid": "rgba(15, 23, 42, 0.05)",
        "status_ok": "#15803d",
        "status_warn": "#b45309",
        "status_err": "#be123c",
        "log_bg": "#ffffff",
        "log_fg": "#0369a1",
        "row_hover": "rgba(15, 23, 42, 0.04)",
        "row_selected": "rgba(79, 86, 192, 0.16)",
        "disabled_bg": "#e2e8f0",
        "disabled_fg": "#5c646b",
        "scroll_handle": "#cbd5e1",
        "scroll_hover": "#94a3b8",
        "accent": "#4f56c0",
        "accent_hover": "#434aa8",
        "accent_pressed": "#383e91",
    }


def _make_vector_icon(kind: str, color: str, size: int = 14, disabled_color: str | None = None) -> QIcon:
    """Render a crisp high-DPI vector QIcon without relying on system emoji glyphs."""
    def _render(hex_color: str) -> QPixmap:
        pix = QPixmap(size * 2, size * 2)
        pix.setDevicePixelRatio(2.0)
        pix.fill(Qt.transparent)
        painter = QPainter(pix)
        painter.setRenderHint(QPainter.Antialiasing)
        c = QColor(hex_color)
        if kind == "play":
            path = QPainterPath()
            path.moveTo(size * 0.28, size * 0.18)
            path.lineTo(size * 0.82, size * 0.50)
            path.lineTo(size * 0.28, size * 0.82)
            path.closeSubpath()
            painter.setPen(Qt.NoPen)
            painter.setBrush(QBrush(c))
            painter.drawPath(path)
        elif kind == "stop":
            painter.setPen(Qt.NoPen)
            painter.setBrush(QBrush(c))
            painter.drawRoundedRect(QRectF(size * 0.22, size * 0.22, size * 0.56, size * 0.56), 2.0, 2.0)
        elif kind == "download":
            pen = QPen(c, 1.6, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
            painter.setPen(pen)
            cx = size * 0.50
            painter.drawLine(QPointF(cx, size * 0.16), QPointF(cx, size * 0.64))
            painter.drawLine(QPointF(cx - size * 0.20, size * 0.46), QPointF(cx, size * 0.66))
            painter.drawLine(QPointF(cx + size * 0.20, size * 0.46), QPointF(cx, size * 0.66))
            painter.drawLine(QPointF(size * 0.20, size * 0.82), QPointF(size * 0.80, size * 0.82))
        elif kind == "warning":
            pen = QPen(c, 1.5, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
            painter.setPen(pen)
            tri = QPainterPath()
            tri.moveTo(size * 0.50, size * 0.14)
            tri.lineTo(size * 0.88, size * 0.84)
            tri.lineTo(size * 0.12, size * 0.84)
            tri.closeSubpath()
            painter.drawPath(tri)
            painter.drawLine(QPointF(size * 0.50, size * 0.40), QPointF(size * 0.50, size * 0.60))
            painter.drawPoint(QPointF(size * 0.50, size * 0.72))
        painter.end()
        return pix

    icon = QIcon(_render(color))
    if disabled_color:
        icon.addPixmap(_render(disabled_color), QIcon.Disabled)
    return icon


_ARROW_ICON_CACHE: dict[tuple[str, str], str] = {}


def _arrow_icon_url(direction: str, color: str) -> str:
    """Return a cached PNG path URI with an anti-aliased triangle arrow for Qt QSS."""
    key = (direction, color)
    cached = _ARROW_ICON_CACHE.get(key)
    if cached and os.path.exists(cached):
        return cached
    try:
        out_dir = Path(tempfile.gettempdir()) / "ping_monitor_ui_icons"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"arrow_{direction}_{color.lstrip('#')}.png"
        pix = QPixmap(16, 12)
        pix.fill(Qt.transparent)
        painter = QPainter(pix)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QBrush(QColor(color)))
        tri = QPainterPath()
        if direction == "up":
            tri.moveTo(8.0, 2.0)
            tri.lineTo(14.0, 10.0)
            tri.lineTo(2.0, 10.0)
        else:
            tri.moveTo(2.0, 2.0)
            tri.lineTo(14.0, 2.0)
            tri.lineTo(8.0, 10.0)
        tri.closeSubpath()
        painter.drawPath(tri)
        painter.end()
        if pix.save(str(out_path), "PNG"):
            url = out_path.as_posix()
            _ARROW_ICON_CACHE[key] = url
            return url
    except OSError:
        pass
    return ""


def _ensure_system_fonts():
    """Ensure standard system fonts are loaded in headless / offscreen QPA environments."""
    if not QFontDatabase.families():
        import platform
        if platform.system() == "Windows":
            fonts_dir = Path(os.environ.get("WINDIR", "C:\\Windows")) / "Fonts"
            for font_file in (
                "segoeui.ttf", "segoeuib.ttf", "segoeuii.ttf",
                "seguisym.ttf", "consola.ttf", "consolab.ttf", "arial.ttf"
            ):
                p = fonts_dir / font_file
                if p.exists():
                    QFontDatabase.addApplicationFont(str(p))


class SortableTableWidgetItem(QTableWidgetItem):
    """Sort numbers by value using direct numeric data while preserving text sorting."""

    def __init__(self, text: str, numeric: bool = False, sort_value: float | None = None):
        super().__init__(text)
        self.numeric = numeric
        if sort_value is not None:
            self.setData(Qt.UserRole, sort_value)
        elif numeric:
            clean = _NUMERIC_RE.sub("", text)
            try:
                self.setData(Qt.UserRole, float(clean))
            except (ValueError, TypeError):
                self.setData(Qt.UserRole, float("inf") if text in ("—", "-", "n/a") else 0.0)

    def set_value(self, text: str, sort_value: float | None = None):
        if sort_value is not None:
            self.setData(Qt.UserRole, sort_value)
        elif self.numeric:
            clean = _NUMERIC_RE.sub("", text)
            try:
                self.setData(Qt.UserRole, float(clean))
            except (ValueError, TypeError):
                self.setData(Qt.UserRole, float("inf") if text in ("—", "-", "n/a") else 0.0)
        if self.text() != text:
            self.setText(text)

    def __lt__(self, other: object) -> bool:
        if self.numeric and getattr(other, "numeric", False):
            v_self = self.data(Qt.UserRole)
            v_other = getattr(other, "data", lambda r: None)(Qt.UserRole)
            if v_self is not None and v_other is not None:
                try:
                    return float(v_self) < float(v_other)
                except (ValueError, TypeError):
                    pass
            # Fallback if UserRole not set
            s_text = self.text()
            o_text = getattr(other, "text", lambda: "")()
            left = _NUMERIC_RE.sub("", s_text)
            right = _NUMERIC_RE.sub("", o_text)
            try:
                return float(left) < float(right)
            except (ValueError, TypeError):
                pass
        return self.text().casefold() < str(getattr(other, "text", lambda: "")()).casefold()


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

        # Metric Stats Cards (2x4 Grid with clean elevated containers)
        stats_frame = QFrame()
        stats_frame.setObjectName("detailStatsFrame")
        stats_layout = QGridLayout(stats_frame)
        stats_layout.setContentsMargins(12, 12, 12, 12)
        stats_layout.setSpacing(10)

        sent, received, loss_pct, min_lat, max_lat, avg_lat = compute_host_stats(self.data)
        valid_latencies = [l for l in self.data.get("latencies", []) if l is not None and l >= 0]
        if min_lat is None and valid_latencies:
            min_lat = min(valid_latencies)
            max_lat = max(valid_latencies)
            avg_lat = sum(valid_latencies) / len(valid_latencies)
        stats = [
            ("Packets Sent", sent),
            ("Packets Received", received),
            ("Packet Loss", f"{loss_pct}%" if loss_pct is not None else "n/a"),
            ("Recent Samples", len(valid_latencies)),
        ]
        if min_lat is not None:
            rfc_jitter = calculate_rfc3550_jitter(valid_latencies)
            stats.extend([
                ("Min Latency", f"{min_lat:.2f} ms"),
                ("Max Latency", f"{max_lat:.2f} ms"),
                ("Avg Latency", f"{avg_lat:.2f} ms"),
                ("RFC Jitter", f"{rfc_jitter:.2f} ms"),
            ])
        else:
            stats.extend([
                ("Min Latency", "—"),
                ("Max Latency", "—"),
                ("Avg Latency", "—"),
                ("RFC Jitter", "—"),
            ])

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
        self.down_lbl = QLabel(
            f"Last Down Event Recorded: {self.data.get('last_down_time', '-')}"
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

        sent, received, loss_pct, min_lat, max_lat, avg_lat = compute_host_stats(self.data)
        valid_latencies = [l for l in self.data.get("latencies", []) if l is not None and l >= 0]
        if min_lat is None and valid_latencies:
            min_lat = min(valid_latencies)
            max_lat = max(valid_latencies)
            avg_lat = sum(valid_latencies) / len(valid_latencies)
        stats = [
            ("Packets Sent", sent),
            ("Packets Received", received),
            ("Packet Loss", f"{loss_pct}%" if loss_pct is not None else "n/a"),
            ("Recent Samples", len(valid_latencies)),
        ]
        if min_lat is not None:
            rfc_jitter = calculate_rfc3550_jitter(valid_latencies)
            stats.extend([
                ("Min Latency", f"{min_lat:.2f} ms"),
                ("Max Latency", f"{max_lat:.2f} ms"),
                ("Avg Latency", f"{avg_lat:.2f} ms"),
                ("RFC Jitter", f"{rfc_jitter:.2f} ms"),
            ])
        else:
            stats.extend([
                ("Min Latency", "—"),
                ("Max Latency", "—"),
                ("Avg Latency", "—"),
                ("RFC Jitter", "—"),
            ])
        for k, v in stats:
            if k in self._stat_val_labels:
                self._stat_val_labels[k].setText(str(v))

        has_down = bool(self.data.get("last_down_time") and self.data.get("last_down_time") != "-")
        if self.down_banner is not None:
            self.down_banner.setVisible(has_down)
            if has_down and self.down_lbl is not None:
                self.down_lbl.setText(f"Last Down Event Recorded: {self.data['last_down_time']}")

        logs = self.data.get("timeline_stats", [])
        new_text = "\n".join(logs[-50:]) if logs else "No timeline logs available."
        if self.log_text.toPlainText() != new_text:
            self.log_text.setText(new_text)
            self.log_text.verticalScrollBar().setValue(self.log_text.verticalScrollBar().maximum())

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
            with open(path, "w", newline="", encoding="utf-8-sig" if is_csv else "utf-8") as f:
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
                        f"# DNS Resolution Failures Report - {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
                    )
                    f.write(
                        f"# Unresolved targets exported: {len(visible_rows)} (of {len(self.dns_issues)} total)\n\n"
                    )
                    for row in visible_rows:
                        host = self.table.item(row, 0).text() if self.table.item(row, 0) else ""
                        err = self.table.item(row, 2).text() if self.table.item(row, 2) else ""
                        ts = self.table.item(row, 3).text() if self.table.item(row, 3) else ""
                        f.write(f"{host:<30} | {err:<40} | {ts}\n")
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


# ---------------------------------------------------------------------------
# Latency Chart
# ---------------------------------------------------------------------------
class LatencyChart(QWidget):
    MAX_HOSTS = 20
    COLORS_DARK = [
        "#6e7bf2",  # 1. Indigo
        "#38bdf8",  # 2. Sky Cyan
        "#34d399",  # 3. Emerald
        "#fbbf24",  # 4. Amber
        "#fb7185",  # 5. Rose
        "#c084fc",  # 6. Violet
        "#2dd4bf",  # 7. Teal
        "#fb923c",  # 8. Orange
        "#a3e635",  # 9. Lime
        "#f472b6",  # 10. Pink
        "#cbd5e1",  # 11. Slate
        "#22d3ee",  # 12. Cyan
        "#facc15",  # 13. Gold
        "#e879f9",  # 14. Fuchsia
        "#4ade80",  # 15. Mint
        "#60a5fa",  # 16. Blue
        "#f87171",  # 17. Coral
        "#a78bfa",  # 18. Purple
        "#5eead4",  # 19. Seafoam
        "#bef264",  # 20. Chartreuse
    ]
    COLORS_LIGHT = [
        "#4338ca",  # 1. Deep Indigo
        "#0284c7",  # 2. Deep Sky
        "#15803d",  # 3. Forest Green
        "#b45309",  # 4. Ochre Amber
        "#be123c",  # 5. Crimson Rose
        "#7e22ce",  # 6. Deep Violet
        "#0f766e",  # 7. Deep Teal
        "#c2410c",  # 8. Burnt Orange
        "#4d7c0f",  # 9. Olive Lime
        "#be185d",  # 10. Deep Pink
        "#475569",  # 11. Slate
        "#0e7490",  # 12. Deep Cyan
        "#a16207",  # 13. Dark Gold
        "#a21caf",  # 14. Magenta
        "#047857",  # 15. Emerald
        "#1d4ed8",  # 16. Royal Blue
        "#b91c1c",  # 17. Brick Red
        "#6d28d9",  # 18. Purple
        "#115e59",  # 19. Pine
        "#3f6212",  # 20. Moss
    ]
    LINE_STYLES = (Qt.SolidLine, Qt.DashLine, Qt.DashDotLine)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.history = {}
        self.max_points = 60
        self._dark = True
        self.total_candidates = 0
        self._host_color_map: dict[str, int] = {}
        self._next_color_idx = 0
        self._selected_host: str | None = None
        self._hover_pos: QPointF | None = None
        self.setMouseTracking(True)
        self.setMinimumSize(240, 240)

    def _color_idx_for_host(self, host: str) -> int:
        idx = self._host_color_map.get(host)
        if idx is None:
            idx = self._next_color_idx
            self._host_color_map[host] = idx
            self._next_color_idx += 1
        return idx

    def _color_for_host(self, host: str, colors: list[str]) -> QColor:
        idx = self._color_idx_for_host(host)
        return QColor(colors[idx % len(colors)])

    def _line_style_for_host(self, host: str) -> Qt.PenStyle:
        idx = self._color_idx_for_host(host)
        if idx < 6:
            return Qt.SolidLine
        if idx < 13:
            return Qt.DashLine
        return Qt.DashDotLine

    def set_dark(self, dark: bool):
        self._dark = dark
        self.update()

    def set_selected_host(self, host: str | None):
        if host != self._selected_host:
            self._selected_host = host
            self.update()

    def set_data(self, host_data, max_points, total_candidates=None):
        self.max_points = max(1, int(max_points))
        if not host_data:
            self._host_color_map.clear()
            self._next_color_idx = 0
        self.history = {}
        for host, data in host_data.items():
            if data.get("latencies"):
                self.history[host] = list(data["latencies"])[-self.max_points:]
                if len(self.history) >= self.MAX_HOSTS:
                    break
        self.total_candidates = total_candidates if total_candidates is not None else len(host_data)
        self.update()

    def mouseMoveEvent(self, event):
        self._hover_pos = event.position()
        self.update()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event):
        if self._hover_pos is not None:
            self._hover_pos = None
            self.update()
        super().leaveEvent(event)

    @staticmethod
    def _elide(text, max_chars=16):
        text = str(text)
        return text if len(text) <= max_chars else text[: max_chars - 1] + "…"

    def paintEvent(self, _event):
        _event.accept()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        dark = self._dark
        t = _theme_tokens(dark)
        bg = QColor(t["bg_table"])
        title_color = QColor(t["text_muted"])
        axis_text = QColor(t["text_caption"])
        grid_color = QColor(255, 255, 255, 16) if dark else QColor(15, 23, 42, 18)
        plot_border = QColor(255, 255, 255, 24) if dark else QColor(15, 23, 42, 24)
        legend_color = QColor(t["text_main"])
        legend_bg = QColor(t["header_bg"])
        drop_color = QColor(t["status_err"])
        colors = self.COLORS_DARK if dark else self.COLORS_LIGHT

        painter.fillRect(self.rect(), bg)
        painter.setPen(title_color)
        title_font = QFont("Segoe UI", 9, QFont.Bold)
        title_font.setStyleHint(QFont.SansSerif)
        title_font.setLetterSpacing(QFont.AbsoluteSpacing, 0.4)
        painter.setFont(title_font)
        if self.total_candidates > self.MAX_HOSTS:
            painter.drawText(16, 22, f"LATENCY TELEMETRY TRACE (FIRST {self.MAX_HOSTS} OF {self.total_candidates} HOSTS)")
        else:
            painter.drawText(16, 22, "LATENCY TELEMETRY TRACE")

        n_hosts = len(self.history)
        legend_w = 196 if n_hosts else 0
        left_axis, top_m, bottom_m, right_gap = 56, 38, 32, 10
        plot = self.rect().adjusted(left_axis, top_m, -(legend_w + right_gap + 6), -bottom_m)
        legend_rect = QRectF(
            self.width() - legend_w - right_gap,
            top_m,
            legend_w,
            max(0, self.height() - top_m - bottom_m),
        )

        if plot.width() < 20 or plot.height() < 20:
            return

        if not self.history:
            painter.setPen(axis_text)
            painter.setFont(QFont("Segoe UI", 10))
            painter.drawText(plot, Qt.AlignCenter, "Waiting for ICMP telemetry samples...")
            return

        valid = [v for vals in self.history.values() for v in vals if v is not None and v >= 0]
        max_latency = max(10.0, (max(valid) if valid else 10.0) * 1.15)

        # Draw grid lines and WCAG AA Y-axis labels
        grid_pen = QPen(grid_color)
        grid_pen.setStyle(Qt.DotLine)
        axis_font = QFont("Consolas", 9)
        axis_font.setStyleHint(QFont.Monospace)
        for i in range(5):
            y = plot.top() + plot.height() * i / 4
            painter.setPen(grid_pen)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            val = max_latency * (4 - i) / 4
            painter.setPen(axis_text)
            painter.setFont(axis_font)
            painter.drawText(
                QRectF(2, y - 9, left_axis - 8, 18),
                Qt.AlignRight | Qt.AlignVCenter,
                f"{val:.0f}ms",
            )

        painter.setPen(QPen(plot_border))
        painter.drawRect(plot)
        painter.save()
        painter.setClipRect(plot)

        x_slots = max(2, max((len(v) for v in self.history.values()), default=2))
        has_selection = bool(self._selected_host and self._selected_host in self.history)

        # Draw non-selected hosts first, selected host last on top
        ordered_items = sorted(
            self.history.items(),
            key=lambda kv: 1 if kv[0] == self._selected_host else 0,
        )

        for host, values in ordered_items:
            if not values:
                continue
            is_selected = host == self._selected_host
            base_color = QColor(self._color_for_host(host, colors))
            if has_selection and not is_selected:
                base_color.setAlpha(88)

            pen = QPen(base_color)
            pen.setWidthF(2.6 if is_selected else 1.8)
            pen.setStyle(Qt.SolidLine if is_selected else self._line_style_for_host(host))
            pen.setCapStyle(Qt.RoundCap)
            pen.setJoinStyle(Qt.RoundJoin)

            n = len(values)
            offset_slot = x_slots - n

            # Split into contiguous valid segments so Null drops leave real visual gaps (never 0ms)
            segments: list[list[QPointF]] = []
            current_seg: list[QPointF] = []
            drop_xs: list[float] = []
            last_valid_pt: QPointF | None = None

            for i, value in enumerate(values):
                x = plot.left() if x_slots <= 1 else plot.left() + plot.width() * (offset_slot + i) / (x_slots - 1)
                if value is None:
                    drop_xs.append(x)
                    if current_seg:
                        segments.append(current_seg)
                        current_seg = []
                else:
                    clamped = max(0.0, min(float(value), max_latency))
                    y = plot.bottom() - plot.height() * clamped / max_latency
                    pt = QPointF(x, y)
                    current_seg.append(pt)
                    last_valid_pt = pt
            if current_seg:
                segments.append(current_seg)

            # Area fill only when <= 4 series OR on the explicitly selected host
            draw_area = is_selected or (n_hosts <= 4 and not has_selection)
            if draw_area:
                for seg in segments:
                    if len(seg) < 2:
                        continue
                    poly_points = [QPointF(seg[0].x(), plot.bottom())] + seg + [QPointF(seg[-1].x(), plot.bottom())]
                    grad = QLinearGradient(0, plot.top(), 0, plot.bottom())
                    fill_top = QColor(base_color)
                    fill_top.setAlpha(36 if is_selected else (24 if dark else 16))
                    grad.setColorAt(0.0, fill_top)
                    fill_bot = QColor(base_color)
                    fill_bot.setAlpha(0)
                    grad.setColorAt(1.0, fill_bot)
                    painter.setPen(Qt.NoPen)
                    painter.setBrush(QBrush(grad))
                    painter.drawPolygon(QPolygonF(poly_points))

            # Draw contiguous valid segments + isolated single-point markers
            painter.setBrush(Qt.NoBrush)
            for seg in segments:
                if len(seg) >= 2:
                    painter.setPen(pen)
                    for i in range(1, len(seg)):
                        painter.drawLine(seg[i - 1], seg[i])
                elif len(seg) == 1:
                    painter.setPen(Qt.NoPen)
                    painter.setBrush(QBrush(base_color))
                    painter.drawEllipse(seg[0], 2.2, 2.2)
                    painter.setBrush(Qt.NoBrush)

            # Mark dropped samples solely on the bottom drop strip (never pulling the curve to 0ms)
            if drop_xs:
                tick_color = QColor(drop_color)
                if has_selection and not is_selected:
                    tick_color.setAlpha(90)
                drop_pen = QPen(tick_color)
                drop_pen.setWidthF(1.6)
                painter.setPen(drop_pen)
                for dx in drop_xs:
                    painter.drawLine(QPointF(dx, plot.bottom() - 7), QPointF(dx, plot.bottom()))
                    painter.drawLine(QPointF(dx - 2.2, plot.bottom() - 9.5), QPointF(dx + 2.2, plot.bottom() - 5.0))
                    painter.drawLine(QPointF(dx - 2.2, plot.bottom() - 5.0), QPointF(dx + 2.2, plot.bottom() - 9.5))

            # Endpoint live indicator dot
            last_is_up = values[-1] is not None
            if last_is_up and last_valid_pt is not None:
                painter.setBrush(QBrush(base_color))
                painter.setPen(Qt.NoPen)
                painter.drawEllipse(last_valid_pt, 3.0 if is_selected else 2.5, 3.0 if is_selected else 2.5)
                halo_pen = QPen(base_color)
                halo_pen.setWidthF(1.0)
                painter.setPen(halo_pen)
                painter.setBrush(Qt.NoBrush)
                painter.drawEllipse(last_valid_pt, 5.0 if is_selected else 4.2, 5.0 if is_selected else 4.2)

        # Read-only interactive hover crosshair + tooltip readout
        if self._hover_pos is not None and QRectF(plot).contains(self._hover_pos) and x_slots >= 2:
            rel_x = (self._hover_pos.x() - plot.left()) / max(1.0, plot.width())
            slot_idx = max(0, min(x_slots - 1, round(rel_x * (x_slots - 1))))
            snap_x = plot.left() + plot.width() * slot_idx / (x_slots - 1)
            cross_pen = QPen(QColor(255, 255, 255, 70) if dark else QColor(15, 23, 42, 70), 1.0, Qt.DashLine)
            painter.setPen(cross_pen)
            painter.drawLine(QPointF(snap_x, plot.top()), QPointF(snap_x, plot.bottom()))

            hover_rows: list[tuple[str, QColor, str]] = []
            for host, values in ordered_items[::-1]:
                offset_slot = x_slots - len(values)
                local_idx = slot_idx - offset_slot
                if 0 <= local_idx < len(values):
                    v = values[local_idx]
                    val_txt = f"{v:.1f} ms" if v is not None else "DROP"
                    c = self._color_for_host(host, colors) if v is not None else drop_color
                    hover_rows.append((host, c, val_txt))
                if len(hover_rows) >= 6:
                    break

            if hover_rows:
                box_w = min(196.0, max(120.0, plot.width() - 16.0))
                line_h = 16.0
                box_h = 22.0 + len(hover_rows) * line_h
                bx = snap_x + 10.0 if (snap_x + 10.0 + box_w) <= plot.right() else snap_x - box_w - 10.0
                bx = max(plot.left() + 4.0, min(bx, plot.right() - box_w - 4.0))
                by = plot.top() + 8.0
                tip_rect = QRectF(bx, by, box_w, box_h)
                tip_bg = QColor(t["bg_card"])
                tip_bg.setAlpha(240)
                painter.setPen(QPen(plot_border))
                painter.setBrush(QBrush(tip_bg))
                painter.drawRoundedRect(tip_rect, 6, 6)

                painter.setFont(QFont("Consolas", 8))
                painter.setPen(axis_text)
                painter.drawText(QRectF(bx + 8, by + 4, box_w - 16, 14), Qt.AlignLeft | Qt.AlignVCenter, f"Sample #{slot_idx + 1}")
                for idx_r, (h_name, h_col, h_val) in enumerate(hover_rows):
                    ry = by + 20 + idx_r * line_h
                    painter.setPen(Qt.NoPen)
                    painter.setBrush(QBrush(h_col))
                    painter.drawEllipse(QPointF(bx + 12, ry + 7), 3, 3)
                    painter.setPen(legend_color)
                    painter.drawText(QRectF(bx + 20, ry, box_w - 86, line_h), Qt.AlignLeft | Qt.AlignVCenter, self._elide(h_name, 14))
                    painter.setPen(h_col)
                    painter.drawText(QRectF(bx + box_w - 66, ry, 58, line_h), Qt.AlignRight | Qt.AlignVCenter, h_val)

        painter.restore()

        # Legend Box (196px wide so full IPv4 addresses fit cleanly + latest value readout)
        painter.fillRect(legend_rect, legend_bg)
        painter.setPen(QPen(plot_border))
        painter.drawRoundedRect(legend_rect, 8, 8)

        row_h = 21
        max_rows = max(1, int(legend_rect.height() // row_h) - 1)
        items = list(self.history.items())
        shown = items[:max_rows]
        hidden = len(items) - len(shown)

        legend_font = QFont("Segoe UI", 9)
        val_font = QFont("Consolas", 8)
        val_font.setStyleHint(QFont.Monospace)
        for idx, (host, values) in enumerate(shown):
            ly = legend_rect.top() + 12 + idx * row_h
            color = self._color_for_host(host, colors)
            is_sel = host == self._selected_host
            lx = legend_rect.left() + 8
            painter.setBrush(QBrush(color))
            painter.setPen(Qt.NoPen)
            painter.drawRoundedRect(QRectF(lx, ly - 3, 12, 6), 3, 3)

            latest_val = values[-1] if values else None
            latest_txt = f"{latest_val:.1f}ms" if latest_val is not None else "DROP"

            painter.setFont(legend_font)
            painter.setPen(legend_color if (is_sel or not has_selection) else axis_text)
            painter.drawText(
                QRectF(lx + 17, ly - 8, legend_w - 82, 16),
                Qt.AlignLeft | Qt.AlignVCenter,
                self._elide(host, 16),
            )
            painter.setFont(val_font)
            painter.setPen(color if latest_val is not None else drop_color)
            painter.drawText(
                QRectF(legend_rect.right() - 62, ly - 8, 54, 16),
                Qt.AlignRight | Qt.AlignVCenter,
                latest_txt,
            )

        extra_omitted = max(0, self.total_candidates - len(items))
        total_omitted = hidden + extra_omitted
        if total_omitted > 0:
            ly = legend_rect.top() + 12 + len(shown) * row_h
            painter.setFont(legend_font)
            painter.setPen(axis_text)
            painter.drawText(
                QRectF(legend_rect.left() + 8, ly - 8, legend_w - 16, 16),
                Qt.AlignLeft | Qt.AlignVCenter,
                f"+{total_omitted} more...",
            )

        painter.setPen(axis_text)
        painter.setFont(QFont("Segoe UI", 9))
        painter.drawText(
            QRectF(plot.left(), plot.bottom() + 6, plot.width(), 20),
            Qt.AlignCenter,
            f"Buffer window: last {self.max_points} telemetry probes",
        )


# ---------------------------------------------------------------------------
# Card-like frame & Metric KPI widgets
# ---------------------------------------------------------------------------
class CardFrame(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("cardFrame")
        self.setFrameShape(QFrame.NoFrame)


class MetricCard(QFrame):
    """Sleek telemetry KPI stat card for top ribbon."""

    def __init__(self, title: str, value: str = "—", subtitle: str = "", accent_color: str = "#5e6ad2", parent=None):
        super().__init__(parent)
        self.setObjectName("metricCard")
        self.setFrameShape(QFrame.NoFrame)
        self.accent_color = accent_color
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 5, 12, 5)
        layout.setSpacing(1)

        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(5)

        self.indicator_dot = QLabel("●")
        self.indicator_dot.setObjectName("metricDot")
        self.indicator_dot.setTextFormat(Qt.PlainText)
        self.indicator_dot.setStyleSheet(f"color: {accent_color}; font-size: 7px; background: transparent;")
        header_row.addWidget(self.indicator_dot)

        self.lbl_title = QLabel(title.upper())
        self.lbl_title.setObjectName("metricTitle")
        self.lbl_title.setTextFormat(Qt.PlainText)
        header_row.addWidget(self.lbl_title, 1)
        layout.addLayout(header_row)

        self.lbl_val = QLabel(value)
        self.lbl_val.setObjectName("metricValue")
        self.lbl_val.setTextFormat(Qt.PlainText)

        self.lbl_sub = QLabel(subtitle)
        self.lbl_sub.setObjectName("metricSub")
        self.lbl_sub.setTextFormat(Qt.PlainText)

        layout.addWidget(self.lbl_val)
        layout.addWidget(self.lbl_sub)

    def set_data(self, value: str, subtitle: str | None = None):
        self.lbl_val.setText(str(value))
        if subtitle is not None:
            self.lbl_sub.setText(str(subtitle))


# ---------------------------------------------------------------------------
# Brand Identity Mark (Apple Squircle Badge & Telemetry Pulse Glyph)
# ---------------------------------------------------------------------------
class BrandIconWidget(QWidget):
    """Custom vector brand icon with an Apple-style squircle badge and telemetry pulse radar glyph."""

    def __init__(self, size: int = 40, parent=None):
        super().__init__(parent)
        self.icon_size = size
        self.setFixedSize(size, size)
        self._dark = True

    def set_dark(self, dark: bool):
        self._dark = dark
        self.update()

    def paintEvent(self, _event):
        _event.accept()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setRenderHint(QPainter.SmoothPixmapTransform)
        w, h = float(self.width()), float(self.height())
        rect = QRectF(0, 0, w, h)

        dark = self._dark

        # 1. Background Squircle with signature Obsidian gradient
        grad = QLinearGradient(0, 0, w, h)
        if dark:
            grad.setColorAt(0.0, QColor("#242834"))
            grad.setColorAt(1.0, QColor("#090a0e"))
        else:
            grad.setColorAt(0.0, QColor("#f6f7fa"))
            grad.setColorAt(1.0, QColor("#e5e7ef"))

        radius = w * 0.26  # Continuous squircle curvature ratio
        painter.setPen(Qt.NoPen)
        painter.setBrush(QBrush(grad))
        painter.drawRoundedRect(rect, radius, radius)

        # Subtle specular rim
        border_pen = QPen(QColor(255, 255, 255, 26 if dark else 16))
        border_pen.setWidthF(1.0)
        painter.setPen(border_pen)
        painter.setBrush(Qt.NoBrush)
        painter.drawRoundedRect(rect.adjusted(0.5, 0.5, -0.5, -0.5), radius, radius)

        # 2. Geometric Telemetry Mark: Radar arc + pulse waveform + Linear Lavender beacon
        cx, cy = w / 2.0, h / 2.0

        # Radar concentric echo arc
        arc_pen = QPen(QColor(94, 106, 210, 110 if dark else 90))
        arc_pen.setWidthF(1.4)
        arc_pen.setCapStyle(Qt.RoundCap)
        painter.setPen(arc_pen)

        r_outer = w * 0.32
        painter.drawArc(
            QRectF(cx - r_outer, cy - r_outer, r_outer * 2, r_outer * 2),
            30 * 16,
            120 * 16,
        )

        # Pulse waveform path
        path = QPainterPath()
        p0 = QPointF(w * 0.18, cy + w * 0.08)
        p1 = QPointF(w * 0.34, cy + w * 0.08)
        p2 = QPointF(w * 0.46, cy - w * 0.24)  # Upward spike
        p3 = QPointF(w * 0.58, cy + w * 0.22)  # Downward rebound
        p4 = QPointF(w * 0.68, cy + w * 0.02)
        p5 = QPointF(w * 0.82, cy + w * 0.02)

        path.moveTo(p0)
        path.lineTo(p1)
        path.lineTo(p2)
        path.lineTo(p3)
        path.lineTo(p4)
        path.lineTo(p5)

        pulse_pen = QPen(QColor("#ffffff") if dark else QColor("#18191b"))
        pulse_pen.setWidthF(2.0)
        pulse_pen.setCapStyle(Qt.RoundCap)
        pulse_pen.setJoinStyle(Qt.RoundJoin)
        painter.setPen(pulse_pen)
        painter.drawPath(path)

        # Glowing focal beacon dot at the apex
        glow_color = QColor(94, 106, 210, 80 if dark else 60)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QBrush(glow_color))
        painter.drawEllipse(p2, 5.0, 5.0)

        core_color = QColor("#5e6ad2" if dark else "#4f56c0")
        painter.setBrush(QBrush(core_color))
        painter.drawEllipse(p2, 2.5, 2.5)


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

        self.packet_size_bytes = self.PACKET_SIZE_BYTES
        self.ping_interval_seconds = self.PING_INTERVAL_SECONDS
        self.graph_history_points = self.GRAPH_HISTORY_POINTS
        self.timeout_seconds = self.TIMEOUT_SECONDS
        self.max_concurrent_probes = MAX_CONCURRENT_PROBES

        self.setWindowTitle("Ping Check — Professional Network Monitor")
        screen = QApplication.primaryScreen()
        if screen is not None:
            available = screen.availableGeometry()
            width = min(1260, int(available.width() * 0.92))
            height = min(880, int(available.height() * 0.9))
            self.resize(width, height)
            win_w, win_h = width, height
        else:
            self.resize(1100, 740)
            win_w, win_h = 1100, 740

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
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        # Header bar
        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 0)
        header.setSpacing(12)

        # Brand Icon Mark
        self.brand_icon = BrandIconWidget(size=40)
        header.addWidget(self.brand_icon, 0, Qt.AlignVCenter)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)

        # Brand Lockup Row: Name + PRO Badge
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
        brand_row.addStretch()

        self.subtitle_label = QLabel("Real-time ICMP telemetry engine & latency diagnostic console")
        self.subtitle_label.setObjectName("brandSubtitle")
        self.subtitle_label.setTextFormat(Qt.PlainText)

        title_col.addLayout(brand_row)
        title_col.addWidget(self.subtitle_label)
        header.addLayout(title_col, 1)

        right_box = QHBoxLayout()
        right_box.setSpacing(10)
        right_box.setAlignment(Qt.AlignRight | Qt.AlignVCenter)

        self.theme_btn = QPushButton()
        self.theme_btn.setFixedSize(36, 30)
        self.theme_btn.setCursor(Qt.PointingHandCursor)
        self.theme_btn.clicked.connect(self.toggle_theme)
        self.theme_btn.setObjectName("themeToggleBtn")

        self.status_pill = QLabel("IDLE")
        self.status_pill.setObjectName("statusIdle")
        self.status_pill.setTextFormat(Qt.PlainText)
        self.status_pill.setFixedHeight(30)
        self.status_pill.setAlignment(Qt.AlignCenter)
        self.status_pill.setMinimumWidth(116)

        right_box.addWidget(self.theme_btn)
        right_box.addWidget(self.status_pill)
        header.addLayout(right_box)
        root.addLayout(header)

        # Telemetry KPI Ribbon
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(8)
        self.card_fleet = MetricCard("Monitored Targets", "0 Targets", "Awaiting start", accent_color="#5e6ad2")
        self.card_reachability = MetricCard("Fleet Reachability", "100%", "0 unreachable", accent_color="#30a46c")
        self.card_latency = MetricCard("Average RTT", "—", "Min / Max —", accent_color="#57c1ff")
        self.card_loss = MetricCard("Global ICMP Loss", "0.0%", "0 dropped pkts", accent_color="#ff6161")
        kpi_row.addWidget(self.card_fleet)
        kpi_row.addWidget(self.card_reachability)
        kpi_row.addWidget(self.card_latency)
        kpi_row.addWidget(self.card_loss)
        root.addLayout(kpi_row)

        # Target Configuration & Parameter Deck (Streamlined 2-Row Command Bar)
        config_card = CardFrame()
        config_layout = QVBoxLayout(config_card)
        config_layout.setContentsMargins(16, 12, 16, 12)
        config_layout.setSpacing(8)

        # Row 1: Target Fleet Input & Primary Start/Stop CTA
        row1 = QHBoxLayout()
        row1.setSpacing(8)

        target_badge = QLabel("TARGETS:")
        target_badge.setObjectName("sectionCaption")
        target_badge.setTextFormat(Qt.PlainText)
        row1.addWidget(target_badge)

        self.host_entry = QLineEdit()
        self.host_entry.setText("8.8.8.8, 1.1.1.1, google.com")
        self.host_entry.setPlaceholderText("Enter target IPs or domains separated by commas (e.g. 8.8.8.8, 1.1.1.1, google.com)")
        self.host_entry.setClearButtonEnabled(True)
        self.host_entry.setFixedHeight(34)
        row1.addWidget(self.host_entry, 1)

        self.import_btn = QPushButton("Import List")
        self.import_btn.clicked.connect(self.import_hosts_from_file)
        self.import_btn.setObjectName("secondaryBtn")
        self.import_btn.setCursor(Qt.PointingHandCursor)
        self.import_btn.setFixedHeight(34)
        row1.addWidget(self.import_btn)

        self.save_config_btn = QPushButton("Save Config")
        self.save_config_btn.clicked.connect(self.save_config)
        self.save_config_btn.setObjectName("secondaryBtn")
        self.save_config_btn.setCursor(Qt.PointingHandCursor)
        self.save_config_btn.setFixedHeight(34)
        row1.addWidget(self.save_config_btn)

        self.start_btn = QPushButton("Start Monitoring")
        self.start_btn.setObjectName("primaryBtn")
        self.start_btn.setCursor(Qt.PointingHandCursor)
        self.start_btn.setFixedHeight(34)
        self.start_btn.setMinimumWidth(148)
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
        self.packet_spin.setFixedHeight(28)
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
        self.interval_spin.setFixedHeight(28)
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
        self.timeout_spin.setFixedHeight(28)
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
        self.history_spin.setFixedHeight(28)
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
        self.concurrency_spin.setFixedHeight(28)
        self.concurrency_spin.setToolTip(
            f"Maximum number of simultaneous ICMP/DNS probes (application limit: {MAX_CONCURRENT_PROBES})."
        )
        conc_box.addWidget(conc_lbl)
        conc_box.addWidget(self.concurrency_spin)
        row2.addLayout(conc_box)

        row2.addStretch()

        # Action Buttons aligned compactly (single Export dropdown keeps Row 2 resilient down to 860px)
        self.clear_btn = QPushButton("Clear")
        self.clear_btn.clicked.connect(self.clear_history)
        self.clear_btn.setEnabled(False)
        self.clear_btn.setObjectName("secondaryBtn")
        self.clear_btn.setCursor(Qt.PointingHandCursor)
        self.clear_btn.setFixedHeight(28)
        row2.addWidget(self.clear_btn)

        self.export_btn = QPushButton("Export")
        self.export_btn.setObjectName("exportBtn")
        self.export_btn.setCursor(Qt.PointingHandCursor)
        self.export_btn.setFixedHeight(28)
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
        # Preserve action references for backwards compatibility with callers/tests
        self.export_csv_btn = self.export_csv_action
        self.export_xlsx_btn = self.export_xlsx_action
        self.export_txt_btn = self.export_txt_action
        self._set_export_enabled(False)
        row2.addWidget(self.export_btn)

        config_layout.addLayout(row2)
        root.addWidget(config_card)

        # Main splitter
        self.vertical_splitter = QSplitter(Qt.Vertical)
        self.vertical_splitter.setObjectName("verticalSplitter")
        root.addWidget(self.vertical_splitter, 1)

        # Upper Deck: Live Telemetry Table
        dash_card = CardFrame()
        dash_layout = QVBoxLayout(dash_card)
        dash_layout.setContentsMargins(14, 12, 14, 12)
        dash_layout.setSpacing(8)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(10)
        dash_title = QLabel("LIVE TELEMETRY TABLE")
        dash_title.setObjectName("strongLabel")
        dash_title.setTextFormat(Qt.PlainText)
        top.addWidget(dash_title)

        dash_hint = QLabel("• Double-click row to inspect")
        dash_hint.setObjectName("tableHint")
        dash_hint.setTextFormat(Qt.PlainText)
        top.addWidget(dash_hint)

        # Integrated Filter Input
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Filter targets...")
        self.search_box.setClearButtonEnabled(True)
        self.search_box.textChanged.connect(self.filter_table)
        self.search_box.setMinimumWidth(180)
        self.search_box.setMaximumWidth(240)
        self.search_box.setFixedHeight(28)
        self.search_box.setObjectName("searchBox")
        top.addWidget(self.search_box)

        # Isolated DNS Failures Pill Button
        self.dns_issues_btn = QPushButton("0 DNS Issues")
        self.dns_issues_btn.setObjectName("dnsIssuesBtn")
        self.dns_issues_btn.setCursor(Qt.PointingHandCursor)
        self.dns_issues_btn.setFixedHeight(28)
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
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels([
            "Host / IP", "Status", "Seq", "Latency", "Packet Loss", "Failures",
        ])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(32)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(False)
        self.table.setShowGrid(True)
        self.table.setToolTip("Double-click any host to open detailed telemetry inspection (or Ctrl+C / right-click to copy)")
        self.table.viewport().setCursor(Qt.PointingHandCursor)
        self.table.doubleClicked.connect(self.on_table_double_click)
        self.table.itemSelectionChanged.connect(lambda: self._on_table_selection_changed(self.table))
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_table_context_menu)
        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        h = self.table.horizontalHeader()
        h.setFixedHeight(34)
        h.setSectionsClickable(True)
        h.setSortIndicatorShown(False)
        h.sectionClicked.connect(self.on_table_header_clicked)
        h.setSectionResizeMode(QHeaderView.Interactive)
        h.setStretchLastSection(True)
        for col_idx, width in enumerate((340, 180, 90, 130, 130, 110)):
            self.table.setColumnWidth(col_idx, width)
            hdr_item = self.table.horizontalHeaderItem(col_idx)
            if hdr_item is not None:
                hdr_item.setTextAlignment((Qt.AlignRight if col_idx in (2, 3, 4, 5) else Qt.AlignLeft) | Qt.AlignVCenter)
        dash_layout.addWidget(self.table)
        self.vertical_splitter.addWidget(dash_card)

        self.lower_splitter = QSplitter(Qt.Horizontal)
        self.lower_splitter.setObjectName("lowerSplitter")

        chart_card = CardFrame()
        chart_layout = QVBoxLayout(chart_card)
        chart_layout.setContentsMargins(10, 10, 10, 10)
        self.chart = LatencyChart()
        chart_layout.addWidget(self.chart)
        self.lower_splitter.addWidget(chart_card)

        down_card = CardFrame()
        down_layout = QVBoxLayout(down_card)
        down_layout.setContentsMargins(14, 12, 14, 12)
        down_layout.setSpacing(6)
        down_title = QLabel("NO ICMP REPLY (HOST MAY STILL BE UP)")
        down_title.setObjectName("strongLabel")
        down_title.setTextFormat(Qt.PlainText)
        self.down_summary_label = QLabel("No targets monitored")
        self.down_summary_label.setObjectName("healthyLabel")
        self.down_summary_label.setTextFormat(Qt.PlainText)
        down_layout.addWidget(down_title)
        down_layout.addWidget(self.down_summary_label)

        self.down_table = QTableWidget()
        self.down_table.setObjectName("noReplyTable")
        self.down_table.setColumnCount(5)
        self.down_table.setHorizontalHeaderLabels(
            ["Host", "Status", "Fails", "Loss", "Last Failed"]
        )
        self.down_table.verticalHeader().setVisible(False)
        self.down_table.verticalHeader().setDefaultSectionSize(32)
        self.down_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.down_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.down_table.setAlternatingRowColors(True)
        self.down_table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.down_table.setSortingEnabled(True)
        self.down_table.setToolTip("Double-click any host to open detailed telemetry inspection (or Ctrl+C / right-click to copy)")
        self.down_table.viewport().setCursor(Qt.PointingHandCursor)
        self.down_table.itemSelectionChanged.connect(lambda: self._on_table_selection_changed(self.down_table))
        self.down_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.down_table.customContextMenuRequested.connect(self._show_down_table_context_menu)
        dh = self.down_table.horizontalHeader()
        dh.setFixedHeight(34)
        dh.setSortIndicatorShown(True)
        dh.setSortIndicator(0, Qt.AscendingOrder)
        dh.setSectionResizeMode(QHeaderView.Interactive)
        dh.setStretchLastSection(True)
        for col_idx, width in enumerate((118, 108, 56, 62, 106)):
            self.down_table.setColumnWidth(col_idx, width)
            hdr_item = self.down_table.horizontalHeaderItem(col_idx)
            if hdr_item is not None:
                hdr_item.setTextAlignment((Qt.AlignRight if col_idx in (2, 3) else Qt.AlignLeft) | Qt.AlignVCenter)
        self.down_table.setShowGrid(True)
        self.down_table.doubleClicked.connect(self.on_down_table_double_click)
        down_layout.addWidget(self.down_table)

        self.lower_splitter.addWidget(down_card)
        self.lower_splitter.setStretchFactor(0, 60)
        self.lower_splitter.setStretchFactor(1, 40)
        self.lower_splitter.setSizes([700, 470])
        self.lower_splitter.setChildrenCollapsible(False)
        self.vertical_splitter.addWidget(self.lower_splitter)
        self.vertical_splitter.setStretchFactor(0, 2)
        self.vertical_splitter.setStretchFactor(1, 3)

        self.footer_label = QLabel("ICMP Echo Prober • Ready")
        self.footer_label.setAlignment(Qt.AlignCenter)
        self.footer_label.setObjectName("appFooter")
        self.footer_label.setTextFormat(Qt.PlainText)
        root.addWidget(self.footer_label)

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
            font-size: 18px;
            font-weight: 700;
            font-family: "Consolas", monospace;
            letter-spacing: -0.3px;
        }}
        QLabel#metricSub {{
            color: {t["text_muted"]};
            font-size: 11px;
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
        QPushButton#themeToggleBtn {{
            background-color: {t["bg_elevated"]};
            color: {t["text_main"]};
            border: 1px solid {t["border_subtle"]};
            border-radius: 7px;
            font-size: 13px;
        }}
        QPushButton#themeToggleBtn:hover {{
            background-color: {t["bg_hover"]};
            border-color: {t["border_highlight"]};
        }}
        QPushButton#themeToggleBtn:pressed {{
            background-color: {t["bg_pressed"]};
        }}
        QPushButton#themeToggleBtn:focus {{
            border: 2px solid {t["border_focus"]};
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
            padding: 6px 10px;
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
            border-right: 1px solid {t["grid"]};
            padding: 7px 14px 7px 10px;
            font-size: 11px;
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
                        else:
                            item.setForeground(text_color)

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

    def _on_table_selection_changed(self, table: QTableWidget):
        if not hasattr(self, "chart"):
            return
        other = self.down_table if table is self.table else self.table
        selected = table.selectionModel().selectedRows()
        if selected:
            other.blockSignals(True)
            other.clearSelection()
            other.blockSignals(False)
            row = selected[0].row()
            item = table.item(row, 0)
            self.chart.set_selected_host(item.text() if item else None)
            return
        other_selected = other.selectionModel().selectedRows()
        if other_selected:
            other_item = other.item(other_selected[0].row(), 0)
            self.chart.set_selected_host(other_item.text() if other_item else None)
        else:
            self.chart.set_selected_host(None)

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
        box.setText(text)
        box.setIcon(QMessageBox.Question)
        box.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
        box.setDefaultButton(QMessageBox.No)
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
        self._last_down_signature = None
        self.table.setRowCount(0)
        self.down_table.setRowCount(0)
        self.chart.set_selected_host(None)
        self.chart.set_data({}, self.graph_history_points)
        self.update_dns_pill(0)

        self._run_id += 1
        t = _theme_tokens(self._is_dark)
        text_color = QColor(t["text_main"])
        queued_color = QColor(t["text_muted"])
        mono_font = QFont("Consolas", 10)
        mono_font.setStyleHint(QFont.Monospace)
        for host in self.hosts:
            self.host_data[host] = create_host_record(host, self.graph_history_points)
            row = self.table.rowCount()
            self.table.insertRow(row)
            values = [host, "Queued", "0", "-", "0%", "0"]
            sort_vals = {2: 0, 3: float("inf"), 4: 0.0, 5: 0}
            for col, value in enumerate(values):
                item = SortableTableWidgetItem(str(value), numeric=col in (2, 3, 4, 5), sort_value=sort_vals.get(col))
                item.setTextAlignment((Qt.AlignRight if col in (2, 3, 4, 5) else Qt.AlignLeft) | Qt.AlignVCenter)
                item.setForeground(queued_color if col == 1 else text_color)
                if col in (2, 3, 4, 5):
                    item.setFont(mono_font)
                self.table.setItem(row, col, item)
                if col == 0:
                    self._host_items[host] = item

        self.is_monitoring = True
        self._stop_pending = False
        if self.search_box.text().strip():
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
        self.set_controls_enabled(True)
        self.start_btn.setEnabled(True)
        self.apply_style()
        self._set_status_idle()
        self._set_export_enabled(bool(self.host_data))
        self.clear_btn.setEnabled(bool(self.host_data))
        self.update_footer_stats()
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
        result, sequence, latency, latency_text = record_probe_result(
            data, result, max_log_entries=self.MAX_LOG_ENTRIES
        )
        status = result.status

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
                loss_pct = (
                    round(((data["sent"] - data["received"]) / data["sent"]) * 100, 1)
                    if data["sent"] else None
                )
                row_values = (
                    target,
                    status,
                    str(sequence),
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
        col0_item = self._host_items.pop(host, None)
        if col0_item is not None:
            row = col0_item.row()
            if row >= 0:
                self.table.removeRow(row)
                return
        for r in range(self.table.rowCount()):
            it = self.table.item(r, 0)
            if it and it.text() == host:
                self.table.removeRow(r)
                break

    def on_table_header_clicked(self, col: int):
        header = self.table.horizontalHeader()
        if self._active_sort_col == col:
            order = (
                Qt.DescendingOrder
                if self._active_sort_order == Qt.AscendingOrder
                else Qt.AscendingOrder
            )
        else:
            order = Qt.DescendingOrder if col in (3, 4, 5) else Qt.AscendingOrder
        self._active_sort_col = col
        self._active_sort_order = order
        header.setSortIndicatorShown(True)
        header.setSortIndicator(col, order)
        self.table.sortItems(col, order)

    @Slot(str, object)
    def update_row(self, host, values, trigger_sort: bool = False, sort_values: dict | None = None):
        col0_item = self._host_items.get(host)
        dark = self._is_dark
        t = _theme_tokens(dark)
        text_color = QColor(t["text_main"])
        if col0_item is None:
            # Re-insert row if host was previously removed (e.g. recovering from a DNS Error)
            row = self.table.rowCount()
            self.table.insertRow(row)
            col0_item = SortableTableWidgetItem(str(values[0]))
            col0_item.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            col0_item.setForeground(text_color)
            self.table.setItem(row, 0, col0_item)
            self._host_items[host] = col0_item
        row = col0_item.row()
        if row < 0:
            return
        mono_font = QFont("Consolas", 10)
        mono_font.setStyleHint(QFont.Monospace)

        for col, value in enumerate(values):
            val_str = str(value)
            sv = sort_values.get(col) if sort_values else None
            item = self.table.item(row, col)
            if item is None:
                item = SortableTableWidgetItem(val_str, numeric=col in (2, 3, 4, 5), sort_value=sv)
                item.setTextAlignment((Qt.AlignRight if col in (2, 3, 4, 5) else Qt.AlignLeft) | Qt.AlignVCenter)
                item.setForeground(text_color)
                if col in (2, 3, 4, 5):
                    item.setFont(mono_font)
                self.table.setItem(row, col, item)
                if col == 0:
                    self._host_items[host] = item
            else:
                if hasattr(item, "set_value"):
                    item.set_value(val_str, sort_value=sv)
                else:
                    if sv is not None:
                        item.setData(Qt.UserRole, sv)
                    if item.text() != val_str:
                        item.setText(val_str)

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

        active_query = self.search_box.text().strip().lower()
        if active_query:
            host_lower = str(values[0]).lower()
            status_lower = status.lower()
            matches = (active_query in host_lower) or (active_query in status_lower)
            self.table.setRowHidden(row, not matches)

    def filter_table(self, text):
        query = text.strip().lower()
        visible_count = 0
        total_rows = self.table.rowCount()
        for row in range(total_rows):
            col0 = self.table.item(row, 0)
            col1 = self.table.item(row, 1)
            host_text = col0.text().lower() if col0 else ""
            status_text = col1.text().lower() if col1 else ""
            matches = (not query) or (query in host_text) or (query in status_text)
            self.table.setRowHidden(row, not matches)
            if matches:
                visible_count += 1

        if query:
            self.host_count_label.setText(f"Showing {visible_count} of {total_rows} targets")
        else:
            up_count = sum(d.get("last_status") == "Connected" for d in self.host_data.values())
            self.host_count_label.setText(f"{up_count} up / {len(self.host_data)} total")

    def keyPressEvent(self, event):
        if event.matches(QKeySequence.Copy):
            focused = self.focusWidget()
            if focused == self.table or (isinstance(focused, QWidget) and focused.parent() == self.table):
                self._copy_table_selection(self.table)
                return
            elif focused == self.down_table or (isinstance(focused, QWidget) and focused.parent() == self.down_table):
                self._copy_table_selection(self.down_table)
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

    def _show_table_context_menu(self, pos):
        item = self.table.itemAt(pos)
        if not item:
            return
        row = item.row()
        host_item = self.table.item(row, 0)
        host = host_item.text() if host_item else ""
        menu = QMenu(self)
        copy_host_act = menu.addAction(f"Copy Host ({host})")
        copy_row_act = menu.addAction("Copy Selected Rows (TSV)")
        menu.addSeparator()
        inspect_act = menu.addAction("Inspect Telemetry Details")
        action = menu.exec(self.table.viewport().mapToGlobal(pos))
        if action == copy_host_act:
            QApplication.clipboard().setText(host)
        elif action == copy_row_act:
            self._copy_table_selection(self.table)
        elif action == inspect_act:
            data = self.host_data.get(host)
            if data:
                dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
                dlg.exec()

    def _show_down_table_context_menu(self, pos):
        item = self.down_table.itemAt(pos)
        if not item:
            return
        row = item.row()
        host_item = self.down_table.item(row, 0)
        host = host_item.text() if host_item else ""
        menu = QMenu(self)
        copy_host_act = menu.addAction(f"Copy Host ({host})")
        copy_row_act = menu.addAction("Copy Selected Rows (TSV)")
        menu.addSeparator()
        inspect_act = menu.addAction("Inspect Telemetry Details")
        action = menu.exec(self.down_table.viewport().mapToGlobal(pos))
        if action == copy_host_act:
            QApplication.clipboard().setText(host)
        elif action == copy_row_act:
            self._copy_table_selection(self.down_table)
        elif action == inspect_act:
            data = self.host_data.get(host)
            if data:
                dlg = HostDetailDialog(host, data, dark=self._is_dark, parent=self)
                dlg.exec()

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
        self._last_down_signature = None
        self._active_sort_col = None
        self._active_sort_order = Qt.AscendingOrder
        self.table.horizontalHeader().setSortIndicatorShown(False)
        self.table.setRowCount(0)
        self.down_table.setRowCount(0)
        self.host_count_label.setText("0 up / 0 total")
        self.down_summary_label.setText("No targets monitored")
        t = _theme_tokens(self._is_dark)
        self.down_summary_label.setStyleSheet(
            f"color: {t['status_ok']}; font-weight: 600; background: transparent;"
        )
        self.chart.set_selected_host(None)
        self.chart.set_data({}, self.graph_history_points)
        self.update_dns_pill(0)
        self._set_export_enabled(False)
        self.clear_btn.setEnabled(False)
        self.update_footer_stats()

    def refresh_dashboard(self):
        if not self.host_data:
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

        # Periodic controlled table re-sort (at most once per second, never on raw packet updates)
        if self._active_sort_col is not None:
            self.table.sortItems(self._active_sort_col, self._active_sort_order)

        up_count = sum(data.get("last_status") == "Connected" for data in self.host_data.values())
        monitored_count = len(self.host_data) - dns_issue_count
        if self.search_box.text().strip():
            self.filter_table(self.search_box.text())
        elif dns_issue_count > 0:
            self.host_count_label.setText(f"{up_count} up / {monitored_count} monitored")
        else:
            self.host_count_label.setText(f"{up_count} up / {len(self.host_data)} total")

        # Live telemetry chart: include Connected, No ICMP Reply, and Unreachable hosts (exclude DNS/probe setup errors)
        chart_targets = {}
        candidate_count = 0
        for host, data in self.host_data.items():
            if data.get("last_status") == "DNS Error":
                continue
            candidate_count += 1
            if (
                len(chart_targets) < LatencyChart.MAX_HOSTS
                and data.get("last_status") in ("Connected", "No ICMP Reply", "Unreachable")
            ):
                chart_targets[host] = data
        self.chart.set_data(chart_targets, self.graph_history_points, total_candidates=candidate_count)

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
            self.down_table.setSortingEnabled(False)
            try:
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
                    mono_font = QFont("Consolas", 10)
                    mono_font.setStyleHint(QFont.Monospace)
                    for host, data in down_hosts:
                        sent = data["sent"]
                        received = data["received"]
                        loss = round(((sent - received) / sent) * 100, 1) if sent else None
                        values = [
                            host,
                            data.get("last_status", "Down"),
                            data.get("consecutive_fails", 0),
                            f"{loss}%" if loss is not None else "n/a",
                            data.get("last_down_time", "-"),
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
                                self.down_table.setItem(row, col, item)
                                if col == 0:
                                    self._down_host_items[host] = item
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
                self.down_table.setSortingEnabled(was_sorting)
        self.update_footer_stats()

    def update_footer_stats(self):
        if not self.host_data:
            self.footer_label.setText("No targets yet • Ready")
            self.card_fleet.set_data("0 Targets", "Awaiting start")
            self.card_reachability.set_data("100%", "0 unreachable")
            self.card_latency.set_data("—", "Min / Max —")
            self.card_loss.set_data("0.0%", "0 dropped pkts")
            return

        total_hosts = len(self.host_data)
        dns_issue_count = sum(d.get("last_status") == "DNS Error" for d in self.host_data.values())
        monitored_hosts = total_hosts - dns_issue_count
        up_count = sum(data.get("last_status") == "Connected" for data in self.host_data.values())
        down_count = sum(self._is_down_status(d.get("last_status")) for d in self.host_data.values())
        reachability_pct = round((up_count / monitored_hosts * 100), 1) if monitored_hosts else 0.0

        total_sent = sum(d["sent"] for d in self.host_data.values())
        total_recv = sum(d["received"] for d in self.host_data.values())
        overall_loss = ((total_sent - total_recv) / total_sent * 100) if total_sent else None

        latency_sum = sum(d.get("latency_sum", 0.0) for d in self.host_data.values())
        latency_cnt = sum(d.get("latency_count", 0) for d in self.host_data.values())
        if latency_cnt:
            avg_lat_str = f"{latency_sum / latency_cnt:.2f} ms"
            minima = [d["min_latency"] for d in self.host_data.values() if d.get("min_latency") is not None]
            maxima = [d["max_latency"] for d in self.host_data.values() if d.get("max_latency") is not None]
            lat_sub = f"Min {min(minima):.1f} / Max {max(maxima):.1f} ms" if minima and maxima else f"{latency_cnt} samples"
        else:
            avg_lat_str = "—"
            lat_sub = "Min / Max —"

        if dns_issue_count > 0:
            self.card_fleet.set_data(f"{monitored_hosts} Monitored", f"{up_count} online / {dns_issue_count} DNS failures")
        else:
            self.card_fleet.set_data(f"{total_hosts} Targets", f"{up_count} online / {down_count} down")
        self.card_reachability.set_data(f"{reachability_pct}%", f"{up_count} reachable")
        self.card_latency.set_data(avg_lat_str, lat_sub)
        loss_str = f"{overall_loss:.1f}%" if overall_loss is not None else "0.0%"
        self.card_loss.set_data(loss_str, f"{total_sent - total_recv} dropped packets")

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
            + f"  |  No reply: {no_reply}  |  DNS/probe issues: {probe_issues}  |  {state}"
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

    window = PingMonitorApp()
    if window._start_maximized:
        window.showMaximized()
    else:
        window.show()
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
