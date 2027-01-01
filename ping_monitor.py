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


_NUMERIC_RE = re.compile(r"[^0-9.+-]")


def _theme_tokens(dark: bool) -> dict[str, str]:
    """Return WCAG 2.1 AA compliant surface, text, border, and status color tokens."""
    if dark:
        return {
            "bg_main": "#0f1219",
            "bg_card": "#161b26",
            "bg_elevated": "#1e2534",
            "bg_hover": "#273044",
            "bg_pressed": "#141924",
            "bg_input": "#121620",
            "bg_table": "#121620",
            "bg_table_alt": "#161b27",
            "header_bg": "#1c2230",
            "text_main": "#f3f5f8",
            "text_muted": "#a3adc0",
            "text_caption": "#9aa4b4",
            "border_subtle": "rgba(255, 255, 255, 0.09)",
            "border_highlight": "rgba(255, 255, 255, 0.22)",
            "border_focus": "#818cf8",
            "grid": "rgba(255, 255, 255, 0.05)",
            "status_ok": "#34d399",
            "status_warn": "#fbbf24",
            "status_err": "#fb7185",
            "status_info": "#38bdf8",
            "log_bg": "#0b0e14",
            "log_fg": "#60c5ff",
            "row_hover": "rgba(255, 255, 255, 0.05)",
            "row_selected": "rgba(99, 102, 241, 0.28)",
            "disabled_bg": "#161a24",
            "disabled_fg": "#8893a5",
            "scroll_handle": "#2d3548",
            "scroll_hover": "#434f6b",
            "accent": "#6366f1",
            "accent_hover": "#7578f5",
            "accent_pressed": "#4f52d6",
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
        "status_info": "#0284c7",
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
_CHECK_ICON_CACHE: dict[str, str] = {}


def _arrow_icon_url(direction: str, color: str) -> str:
    """Return a cached PNG path URI with an anti-aliased triangle arrow for Qt QSS."""
    safe_dir = "up" if direction == "up" else "down"
    safe_hex = re.sub(r"[^0-9a-fA-F]", "", str(color))[:8] or "ffffff"
    key = (safe_dir, safe_hex.lower())
    cached = _ARROW_ICON_CACHE.get(key)
    if cached and os.path.exists(cached):
        return cached
    try:
        out_dir = Path(tempfile.gettempdir()) / "ping_monitor_ui_icons"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"arrow_{safe_dir}_{safe_hex.lower()}.png"
        pix = QPixmap(16, 12)
        pix.fill(Qt.transparent)
        painter = QPainter(pix)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QBrush(QColor(f"#{safe_hex}")))
        tri = QPainterPath()
        if safe_dir == "up":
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


def _check_icon_url(color: str = "#ffffff") -> str:
    """Return a cached PNG path URI with an anti-aliased checkmark for table checkboxes."""
    safe_hex = (re.sub(r"[^0-9a-fA-F]", "", str(color))[:8] or "ffffff").lower()
    cached = _CHECK_ICON_CACHE.get(safe_hex)
    if cached and os.path.exists(cached):
        return cached
    try:
        out_dir = Path(tempfile.gettempdir()) / "ping_monitor_ui_icons"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"check_{safe_hex}.png"
        pix = QPixmap(28, 28)
        pix.fill(Qt.transparent)
        painter = QPainter(pix)
        painter.setRenderHint(QPainter.Antialiasing)
        pen = QPen(QColor(f"#{safe_hex}"), 3.4, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
        painter.setPen(pen)
        path = QPainterPath()
        path.moveTo(6.0, 14.5)
        path.lineTo(11.8, 20.2)
        path.lineTo(22.2, 8.2)
        painter.drawPath(path)
        painter.end()
        if pix.save(str(out_path), "PNG"):
            url = out_path.as_posix()
            _CHECK_ICON_CACHE[safe_hex] = url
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
        u_self = self.data(Qt.UserRole)
        u_other = getattr(other, "data", lambda r: None)(Qt.UserRole)
        if isinstance(u_self, str) and isinstance(u_other, str):
            norm_s = "" if u_self in ("-", "—") else u_self.casefold()
            norm_o = "" if u_other in ("-", "—") else u_other.casefold()
            return norm_s < norm_o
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


# ---------------------------------------------------------------------------
# Telemetry Trace Ranking & Latency Chart
# ---------------------------------------------------------------------------
TRACE_RANK_LIMIT = 15


def _extract_host_rtt_metrics(data: dict) -> tuple[bool, float, float, float]:
    """Return (has_valid_reply, loss_pct, avg_rtt, last_rtt) for ranking telemetry traces."""
    sent = int(data.get("sent", 0) or 0)
    recv = int(data.get("received", 0) or 0)
    lat_cnt = int(data.get("latency_count", 0) or 0)
    valid_recent = [
        float(v) for v in data.get("latencies", ())
        if v is not None and isinstance(v, (int, float)) and math.isfinite(v) and v >= 0
    ]
    has_valid = lat_cnt > 0 or bool(valid_recent)
    if sent > 0:
        loss_pct = max(0.0, min(100.0, (sent - recv) / sent * 100.0))
    else:
        loss_pct = 0.0 if has_valid else 100.0

    if lat_cnt > 0:
        avg_rtt = float(data.get("latency_sum", 0.0)) / lat_cnt
    elif valid_recent:
        avg_rtt = sum(valid_recent) / len(valid_recent)
    else:
        avg_rtt = float("inf")

    raw_last = data.get("last_latency")
    if isinstance(raw_last, (int, float)) and math.isfinite(raw_last) and raw_last >= 0:
        last_rtt = float(raw_last)
    elif valid_recent:
        last_rtt = valid_recent[-1]
    else:
        last_rtt = float("inf")
    return has_valid, loss_pct, avg_rtt, last_rtt


def rank_best_hosts(
    candidates: list[tuple[str, dict]],
    limit: int = TRACE_RANK_LIMIT,
) -> list[tuple[str, dict]]:
    """Return up to `limit` best-performing targets (reachable, lowest loss, lowest RTT)."""
    cap = max(0, int(limit))
    if cap == 0 or not candidates:
        return []

    def _best_key(item: tuple[str, dict]) -> tuple[int, int, float, float, float, str]:
        host, d = item
        has_valid, loss_pct, avg_rtt, last_rtt = _extract_host_rtt_metrics(d)
        no_reply_penalty = 0 if has_valid else 1
        down_penalty = 0 if d.get("last_status") == "Connected" else 1
        return (
            no_reply_penalty,
            down_penalty,
            round(loss_pct, 4),
            round(avg_rtt, 4) if math.isfinite(avg_rtt) else float("inf"),
            round(last_rtt, 4) if math.isfinite(last_rtt) else float("inf"),
            str(host).casefold(),
        )

    return sorted(candidates, key=_best_key)[:cap]


def rank_worst_hosts(
    candidates: list[tuple[str, dict]],
    limit: int = TRACE_RANK_LIMIT,
) -> list[tuple[str, dict]]:
    """Return up to `limit` worst-performing targets (highest loss, down state, highest RTT)."""
    cap = max(0, int(limit))
    if cap == 0 or not candidates:
        return []

    def _worst_key(item: tuple[str, dict]) -> tuple[float, int, int, float, float, str]:
        host, d = item
        _has_valid, loss_pct, avg_rtt, last_rtt = _extract_host_rtt_metrics(d)
        is_down = 1 if d.get("last_status") != "Connected" else 0
        fails = int(d.get("consecutive_fails", 0) or 0)
        avg_score = round(avg_rtt, 4) if math.isfinite(avg_rtt) else float("inf")
        last_score = round(last_rtt, 4) if math.isfinite(last_rtt) else float("inf")
        return (
            -round(loss_pct, 4),
            -is_down,
            -fails,
            -avg_score,
            -last_score,
            str(host).casefold(),
        )

    return sorted(candidates, key=_worst_key)[:cap]


class LatencyChart(QWidget):
    host_clicked = Signal(str)
    MAX_HOSTS = TRACE_RANK_LIMIT
    MAX_SELECTED_HOSTS = 50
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
        self._selected_hosts: list[str] = []
        self._legend_spotlight_host: str | None = None
        self._hover_pos: QPointF | None = None
        self._show_p95_line: bool = True
        self._chart_mode: str = "best"
        self._mode_label: str = "BEST 15"
        self._legend_scroll_offset: int = 0
        self._legend_rect: QRectF = QRectF()
        self._plot_rect: QRectF = QRectF()
        self._hover_state: tuple[bool, int] = (False, -1)
        self._legend_hit_rects: list[tuple[QRectF, str]] = []
        self.setMouseTracking(True)
        self.setMinimumSize(240, 220)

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
        return self.LINE_STYLES[(idx // 5) % len(self.LINE_STYLES)]

    def set_dark(self, dark: bool):
        self._dark = dark
        self.update()

    def set_show_p95_line(self, enabled: bool):
        self._show_p95_line = bool(enabled)
        self.update()

    def set_mode(self, mode: str, label: str = ""):
        self._chart_mode = mode
        self._mode_label = label
        self._legend_spotlight_host = None
        self._legend_scroll_offset = 0
        self.update()

    def set_mode_label(self, label: str):
        self._mode_label = label
        self.update()

    def set_selected_host(self, host: str | None):
        self.set_selected_hosts([host] if host else [], primary=host)

    def set_selected_hosts(self, hosts: list[str] | tuple[str, ...], primary: str | None = None):
        ordered = list(dict.fromkeys(str(h) for h in hosts if h))
        if primary and primary not in ordered:
            ordered.append(str(primary))
        resolved_primary = primary if primary else (ordered[0] if ordered else None)
        if self._legend_spotlight_host and self._legend_spotlight_host not in ordered:
            self._legend_spotlight_host = None
        if ordered != self._selected_hosts or resolved_primary != self._selected_host:
            self._selected_hosts = ordered
            self._selected_host = resolved_primary
            self.update()

    def toggle_legend_spotlight(self, host: str | None):
        new_val = None if (host is None or self._legend_spotlight_host == host) else host
        if new_val != self._legend_spotlight_host:
            self._legend_spotlight_host = new_val
            self.update()

    def set_data(self, host_data, max_points, total_candidates=None, max_hosts=None):
        self.max_points = max(1, int(max_points))
        limit = self.MAX_HOSTS if max_hosts is None else max(1, int(max_hosts))
        if not host_data:
            if not self._selected_hosts:
                self._host_color_map.clear()
                self._next_color_idx = 0
            self._legend_scroll_offset = 0
        self.history = {}
        for host, data in host_data.items():
            if data.get("latencies"):
                self.history[host] = list(data["latencies"])[-self.max_points:]
                if len(self.history) >= limit:
                    break
        self.total_candidates = total_candidates if total_candidates is not None else len(host_data)
        if self._legend_scroll_offset >= max(1, len(self.history)):
            self._legend_scroll_offset = 0
        self._hover_state = self._compute_hover_state(self._hover_pos)
        self.update()

    def _compute_hover_state(self, pos: QPointF | None) -> tuple[bool, int]:
        if pos is None or not self.history or self._plot_rect.width() < 20 or not self._plot_rect.contains(pos):
            return (False, -1)
        x_slots = max(2, max((len(v) for v in self.history.values()), default=2))
        if x_slots < 2:
            return (False, -1)
        rel_x = (pos.x() - self._plot_rect.left()) / max(1.0, self._plot_rect.width())
        slot_idx = max(0, min(x_slots - 1, round(rel_x * (x_slots - 1))))
        return (True, slot_idx)

    def wheelEvent(self, event):
        if self._legend_rect.contains(event.position()) and len(self.history) > 1:
            delta_y = event.angleDelta().y()
            if delta_y != 0:
                step = -1 if delta_y > 0 else 1
                self._legend_scroll_offset = max(0, min(len(self.history) - 1, self._legend_scroll_offset + step))
                self.update()
                event.accept()
                return
        super().wheelEvent(event)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            pos = event.position()
            for rect, host in self._legend_hit_rects:
                if rect.contains(pos):
                    self.host_clicked.emit(host)
                    break
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        pos = event.position()
        new_state = self._compute_hover_state(pos)
        self._hover_pos = pos
        if new_state != self._hover_state:
            self._hover_state = new_state
            self.update()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event):
        if self._hover_pos is not None:
            self._hover_pos = None
            if self._hover_state != (False, -1):
                self._hover_state = (False, -1)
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

        self._legend_hit_rects = []
        painter.fillRect(self.rect(), bg)
        painter.setPen(title_color)
        title_font = QFont("Segoe UI", 9, QFont.Bold)
        title_font.setStyleHint(QFont.SansSerif)
        title_font.setLetterSpacing(QFont.AbsoluteSpacing, 0.4)
        painter.setFont(title_font)
        n_hosts = len(self.history)
        legend_w = 196 if n_hosts else 0
        left_axis, top_m, bottom_m, right_gap = 56, 32, 28, 10
        plot = self.rect().adjusted(left_axis, top_m, -(legend_w + right_gap + 6), -bottom_m)
        self._plot_rect = QRectF(plot)
        legend_rect = QRectF(
            self.width() - legend_w - right_gap,
            top_m,
            legend_w,
            max(0, self.height() - top_m - bottom_m),
        )
        self._legend_rect = legend_rect if n_hosts else QRectF()

        if self._chart_mode == "selected":
            sel_cnt = len(self._selected_hosts)
            if sel_cnt == 0:
                title_txt = "LATENCY TELEMETRY TRACE • SELECTED"
            elif self.total_candidates > n_hosts and n_hosts >= self.MAX_SELECTED_HOSTS:
                title_txt = f"LATENCY TELEMETRY TRACE • SELECTED ({n_hosts} OF {self.total_candidates})"
            else:
                title_txt = f"LATENCY TELEMETRY TRACE • SELECTED ({sel_cnt})"
        elif self._chart_mode in ("best", "worst"):
            tag = self._mode_label or ("BEST 15" if self._chart_mode == "best" else "WORST 15")
            if self.total_candidates > self.MAX_HOSTS:
                title_txt = f"LATENCY TELEMETRY TRACE • {tag} (OF {self.total_candidates})"
            else:
                title_txt = f"LATENCY TELEMETRY TRACE • {tag}"
        else:
            mode_tag = f" • {self._mode_label}" if self._mode_label else ""
            title_txt = f"LATENCY TELEMETRY TRACE{mode_tag}"

        valid = [v for vals in self.history.values() for v in vals if v is not None and v >= 0]
        stats_summary_txt = ""
        if valid and plot.width() >= 20 and plot.height() >= 20:
            p95_all = calculate_percentile(valid, 95.0)
            avg_all = sum(valid) / len(valid)
            min_all = min(valid)
            stats_summary_txt = f"Min {min_all:.1f}  •  Avg {avg_all:.1f}  •  P95 {p95_all:.1f} ms"

        stats_font = QFont("Consolas", 8)
        stats_w = QFontMetrics(stats_font).horizontalAdvance(stats_summary_txt) + 18 if stats_summary_txt else 0
        avail_title_w = max(80, self.width() - 14 - right_gap - stats_w)
        elided_title = QFontMetrics(title_font).elidedText(title_txt, Qt.ElideRight, avail_title_w)
        painter.drawText(14, 20, elided_title)

        if plot.width() < 20 or plot.height() < 20:
            return

        if not self.history:
            painter.setPen(QPen(plot_border))
            painter.drawRect(plot)
            painter.setPen(axis_text)
            painter.setFont(QFont("Segoe UI", 10))
            if self._chart_mode == "selected" and not self._selected_hosts:
                empty_msg = (
                    "No hosts selected — click rows or checkboxes in Live Telemetry "
                    "to compare multiple ping traces"
                )
            else:
                empty_msg = "Waiting for ICMP telemetry samples..."
            painter.drawText(plot.adjusted(18, 8, -18, -8), Qt.AlignCenter | Qt.TextWordWrap, empty_msg)
            return

        max_latency = max(10.0, (max(valid) if valid else 10.0) * 1.15)

        if stats_summary_txt:
            painter.setPen(axis_text)
            painter.setFont(stats_font)
            painter.drawText(
                QRectF(left_axis, 6, max(100.0, self.width() - left_axis - right_gap), 18),
                Qt.AlignRight | Qt.AlignVCenter,
                stats_summary_txt,
            )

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
        if self._chart_mode == "selected":
            if self._legend_spotlight_host and self._legend_spotlight_host in self.history:
                highlighted_hosts = {self._legend_spotlight_host}
                dim_unselected = True
            else:
                highlighted_hosts = set(self.history.keys())
                dim_unselected = False
        else:
            selected_in_chart = {h for h in self._selected_hosts if h in self.history}
            if not selected_in_chart and self._selected_host and self._selected_host in self.history:
                selected_in_chart = {self._selected_host}
            highlighted_hosts = selected_in_chart
            dim_unselected = bool(selected_in_chart)

        # Optional P95 reference line across the plot area
        if self._show_p95_line and valid:
            p95_source = (
                [
                    v
                    for h in highlighted_hosts
                    for v in self.history.get(h, ())
                    if v is not None and v >= 0
                ]
                if dim_unselected
                else valid
            )
            if p95_source:
                p95_ref = calculate_percentile(p95_source, 95.0)
                clamped_p95 = max(0.0, min(float(p95_ref), max_latency))
                p95_y = plot.bottom() - plot.height() * clamped_p95 / max_latency
                p95_color = QColor(t["status_warn"])
                p95_pen = QPen(p95_color)
                p95_pen.setWidthF(1.1)
                p95_pen.setStyle(Qt.DashLine)
                painter.setPen(p95_pen)
                painter.drawLine(QPointF(plot.left(), p95_y), QPointF(plot.right(), p95_y))
                pill_w, pill_h = 74.0, 15.0
                pill_y = max(plot.top() + 2.0, min(p95_y - pill_h / 2.0, plot.bottom() - pill_h - 2.0))
                pill_rect = QRectF(plot.right() - pill_w - 6.0, pill_y, pill_w, pill_h)
                pill_bg = QColor(t["bg_card"])
                pill_bg.setAlpha(225)
                painter.setPen(QPen(p95_color, 0.9))
                painter.setBrush(QBrush(pill_bg))
                painter.drawRoundedRect(pill_rect, 4.0, 4.0)
                painter.setFont(QFont("Consolas", 7, QFont.Bold))
                painter.drawText(pill_rect, Qt.AlignCenter, f"P95 {p95_ref:.1f}ms")

        # Draw background series first, highlighted/focused series last on top
        ordered_items = sorted(
            self.history.items(),
            key=lambda kv: (
                1 if kv[0] in highlighted_hosts else 0,
                1 if kv[0] == self._selected_host else 0,
            ),
        )

        for host, values in ordered_items:
            if not values:
                continue
            is_highlighted = host in highlighted_hosts
            is_primary_focus = host == self._selected_host
            base_color = QColor(self._color_for_host(host, colors))
            if dim_unselected and not is_highlighted:
                base_color.setAlpha(88)

            pen = QPen(base_color)
            if self._chart_mode == "selected" and not dim_unselected:
                pen.setWidthF(2.4 if (is_primary_focus and n_hosts <= 6) else 2.0)
                pen.setStyle(Qt.SolidLine if n_hosts == 1 else self._line_style_for_host(host))
            else:
                pen.setWidthF(2.6 if (dim_unselected and is_highlighted) else 1.8)
                pen.setStyle(
                    Qt.SolidLine
                    if (dim_unselected and is_highlighted and len(highlighted_hosts) == 1)
                    else self._line_style_for_host(host)
                )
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

            # Area fill only when <= 3 active series so overlapping fills stay clean
            if self._chart_mode == "selected" and not dim_unselected:
                draw_area = n_hosts <= 3
            else:
                draw_area = (dim_unselected and is_highlighted and len(highlighted_hosts) <= 3) or (
                    n_hosts <= 4 and not dim_unselected
                )
            if draw_area:
                for seg in segments:
                    if len(seg) < 2:
                        continue
                    poly_points = [QPointF(seg[0].x(), plot.bottom())] + seg + [QPointF(seg[-1].x(), plot.bottom())]
                    grad = QLinearGradient(0, plot.top(), 0, plot.bottom())
                    fill_top = QColor(base_color)
                    fill_top.setAlpha(34 if (dim_unselected and is_highlighted) else (24 if dark else 16))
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
                if dim_unselected and not is_highlighted:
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
                emph = (dim_unselected and is_highlighted) or (self._chart_mode == "selected" and is_primary_focus)
                painter.setBrush(QBrush(base_color))
                painter.setPen(Qt.NoPen)
                painter.drawEllipse(last_valid_pt, 3.0 if emph else 2.5, 3.0 if emph else 2.5)
                halo_pen = QPen(base_color)
                halo_pen.setWidthF(1.0)
                painter.setPen(halo_pen)
                painter.setBrush(Qt.NoBrush)
                painter.drawEllipse(last_valid_pt, 5.0 if emph else 4.2, 5.0 if emph else 4.2)

        # Read-only interactive hover crosshair + tooltip readout
        if self._hover_pos is not None and QRectF(plot).contains(self._hover_pos) and x_slots >= 2:
            rel_x = (self._hover_pos.x() - plot.left()) / max(1.0, plot.width())
            slot_idx = max(0, min(x_slots - 1, round(rel_x * (x_slots - 1))))
            snap_x = plot.left() + plot.width() * slot_idx / (x_slots - 1)
            cross_pen = QPen(QColor(255, 255, 255, 70) if dark else QColor(15, 23, 42, 70), 1.0, Qt.DashLine)
            painter.setPen(cross_pen)
            painter.drawLine(QPointF(snap_x, plot.top()), QPointF(snap_x, plot.bottom()))

            line_h = 15.0
            max_tip_rows = max(4, min(15, int((plot.height() - 34.0) // line_h)))
            hover_rows: list[tuple[str, QColor, str]] = []
            for host, values in ordered_items[::-1]:
                offset_slot = x_slots - len(values)
                local_idx = slot_idx - offset_slot
                if 0 <= local_idx < len(values):
                    v = values[local_idx]
                    val_txt = f"{v:.1f} ms" if v is not None else "DROP"
                    c = self._color_for_host(host, colors) if v is not None else drop_color
                    hover_rows.append((host, c, val_txt))
                if len(hover_rows) >= max_tip_rows:
                    break

            if hover_rows:
                box_w = min(200.0, max(120.0, plot.width() - 16.0))
                box_h = 22.0 + len(hover_rows) * line_h
                bx = snap_x + 10.0 if (snap_x + 10.0 + box_w) <= plot.right() else snap_x - box_w - 10.0
                bx = max(plot.left() + 4.0, min(bx, plot.right() - box_w - 4.0))
                by = max(plot.top() + 4.0, min(plot.top() + 8.0, plot.bottom() - box_h - 4.0))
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

        # Legend Box (196px wide; fits all 15 traces cleanly, scrollable when >15 selected)
        painter.fillRect(legend_rect, legend_bg)
        painter.setPen(QPen(plot_border))
        painter.drawRoundedRect(legend_rect, 8, 8)

        items = list(self.history.items())
        avail_leg_h = max(20.0, legend_rect.height() - 8.0)
        target_rows = max(1, min(15, len(items)))
        ideal_h = int(avail_leg_h // target_rows)
        row_h = max(15, min(20, ideal_h)) if avail_leg_h < 300.0 else 20
        capacity = max(1, int(avail_leg_h // row_h))
        extra_capped = max(0, self.total_candidates - len(items)) if self._chart_mode == "selected" else 0
        needs_footer = (len(items) > capacity) or (extra_capped > 0)

        if not needs_footer:
            self._legend_scroll_offset = 0
            shown = items
            footer_txt = ""
        else:
            visible_slots = max(1, capacity - 1)
            max_offset = max(0, len(items) - visible_slots)
            self._legend_scroll_offset = max(0, min(self._legend_scroll_offset, max_offset))
            shown = items[self._legend_scroll_offset : self._legend_scroll_offset + visible_slots]
            hidden_total = (len(items) - len(shown)) + extra_capped
            if len(items) > visible_slots:
                end_idx = self._legend_scroll_offset + len(shown)
                footer_txt = f"{self._legend_scroll_offset + 1}–{end_idx} of {len(items) + extra_capped} (scroll)"
            else:
                footer_txt = f"+{hidden_total} more..."

        compact_leg = row_h < 18
        legend_font = QFont("Segoe UI", 8 if compact_leg else 9)
        val_font = QFont("Consolas", 8)
        val_font.setStyleHint(QFont.Monospace)
        top_pad = 10 if compact_leg else 12
        for idx, (host, values) in enumerate(shown):
            ly = legend_rect.top() + top_pad + idx * row_h
            hit_rect = QRectF(legend_rect.left() + 2, ly - row_h * 0.48, legend_w - 4, row_h)
            self._legend_hit_rects.append((hit_rect, host))
            color = self._color_for_host(host, colors)
            if self._chart_mode == "selected":
                is_leg_sel = (
                    host == self._legend_spotlight_host
                    if self._legend_spotlight_host
                    else (host == self._selected_host and len(items) > 1)
                )
            else:
                is_leg_sel = host in highlighted_hosts
            if is_leg_sel:
                sel_bg = QColor("#252d43") if dark else QColor("#dfe3fb")
                painter.setPen(QPen(QColor(t["accent"]), 1.0))
                painter.setBrush(QBrush(sel_bg))
                painter.drawRoundedRect(hit_rect, 4.0, 4.0)
            lx = legend_rect.left() + 8
            painter.setBrush(QBrush(color))
            painter.setPen(Qt.NoPen)
            painter.drawRoundedRect(QRectF(lx, ly - 3, 12, 6), 3, 3)

            latest_val = values[-1] if values else None
            latest_txt = f"{latest_val:.1f}ms" if latest_val is not None else "DROP"

            painter.setFont(legend_font)
            text_active = (host in highlighted_hosts) or not dim_unselected
            painter.setPen(legend_color if text_active else axis_text)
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

        if footer_txt:
            ly = legend_rect.top() + 12 + len(shown) * row_h
            painter.setFont(QFont("Segoe UI", 8))
            painter.setPen(axis_text)
            painter.drawText(
                QRectF(legend_rect.left() + 8, ly - 8, legend_w - 16, 16),
                Qt.AlignLeft | Qt.AlignVCenter,
                footer_txt,
            )

        painter.setPen(axis_text)
        painter.setFont(QFont("Segoe UI", 9))
        painter.drawText(
            QRectF(plot.left(), plot.bottom() + 6, plot.width(), 20),
            Qt.AlignCenter,
            f"Buffer window: last {self.max_points} telemetry probes",
        )


# ---------------------------------------------------------------------------
# Sparkline Delegate & Embedded Host Inspector Panel
# ---------------------------------------------------------------------------
class SparklineDelegate(QStyledItemDelegate):
    """Render compact inline latency sparkline + drop ticks inside table Trend column."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._dark = True

    def set_dark(self, dark: bool):
        self._dark = dark

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index):
        self.initStyleOption(option, index)
        painter.save()
        if option.widget is not None:
            option.widget.style().drawPrimitive(QStyle.PE_PanelItemViewItem, option, painter, option.widget)
        painter.setRenderHint(QPainter.Antialiasing)

        t = _theme_tokens(self._dark)
        samples = index.data(Qt.UserRole + 1)
        status = index.data(Qt.UserRole + 2) or ""

        rect = option.rect.adjusted(5, 4, -5, -4)
        if rect.width() < 12 or rect.height() < 6:
            painter.restore()
            return

        if not samples:
            painter.setPen(QColor(t["text_caption"]))
            painter.drawText(rect, Qt.AlignCenter, "—")
            painter.restore()
            return

        recent = list(samples)[-30:]
        valid = [float(v) for v in recent if v is not None and v >= 0]

        # Subtle baseline
        base_pen = QPen(QColor(255, 255, 255, 18) if self._dark else QColor(15, 23, 42, 20), 1.0)
        painter.setPen(base_pen)
        painter.drawLine(QPointF(rect.left(), rect.bottom()), QPointF(rect.right(), rect.bottom()))

        if is_down_status(status) or (valid and len(valid) < len(recent) * 0.7):
            line_color = QColor(t["status_err"])
        elif valid and (max(valid) >= 150.0 or (sum(valid) / len(valid)) >= 100.0 or len(valid) < len(recent)):
            line_color = QColor(t["status_warn"])
        else:
            line_color = QColor(t["status_ok"])

        n = len(recent)
        min_v = min(valid) if valid else 0.0
        max_v = max(valid) if valid else 1.0
        span = max(1.0, max_v - min_v)

        segments: list[list[QPointF]] = []
        current_seg: list[QPointF] = []
        drop_xs: list[float] = []

        for idx, val in enumerate(recent):
            x = rect.left() if n == 1 else rect.left() + rect.width() * idx / (n - 1)
            if val is None:
                drop_xs.append(x)
                if current_seg:
                    segments.append(current_seg)
                    current_seg = []
            else:
                norm = 0.5 if max_v == min_v else (float(val) - min_v) / span
                y = rect.bottom() - 2.0 - norm * max(2.0, rect.height() - 4.0)
                current_seg.append(QPointF(x, y))
        if current_seg:
            segments.append(current_seg)

        pen = QPen(line_color, 1.4, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
        painter.setPen(pen)
        for seg in segments:
            if len(seg) >= 2:
                for i in range(1, len(seg)):
                    painter.drawLine(seg[i - 1], seg[i])
            elif len(seg) == 1:
                painter.setBrush(QBrush(line_color))
                painter.drawEllipse(seg[0], 1.6, 1.6)
                painter.setBrush(Qt.NoBrush)

        if drop_xs:
            drop_pen = QPen(QColor(t["status_err"]), 1.4)
            painter.setPen(drop_pen)
            for dx in drop_xs:
                painter.drawLine(QPointF(dx, rect.bottom() - 5.0), QPointF(dx, rect.bottom()))

        painter.restore()


class HostInspectorPanel(QWidget):
    """Embedded live telemetry inspector for the currently selected host."""

    popout_requested = Signal(str)

    METRIC_KEYS = (
        ("Sent", "sent"),
        ("Received", "received"),
        ("Loss %", "loss"),
        ("Consec Fails", "fails"),
        ("Min RTT", "min"),
        ("Avg RTT", "avg"),
        ("Max RTT", "max"),
        ("Max Streak", "max_streak"),
        ("P95 RTT", "p95"),
        ("P99 RTT", "p99"),
        ("RFC Jitter", "jitter"),
        ("Down Events", "down_events"),
    )

    def __init__(self, dark: bool = True, parent=None):
        super().__init__(parent)
        self._dark = dark
        self._host: str | None = None
        self._data: dict | None = None
        self._last_pill_state = None
        self._val_labels: dict[str, QLabel] = {}
        self._build_ui()
        self.set_dark(dark)

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.setSpacing(6)

        hdr = QHBoxLayout()
        hdr.setSpacing(6)

        self.host_label = QLabel("Select a host row or legend entry")
        self.host_label.setObjectName("inspectorHostTitle")
        self.host_label.setTextFormat(Qt.PlainText)
        hdr.addWidget(self.host_label, 1)

        self.status_pill = QLabel("—")
        self.status_pill.setTextFormat(Qt.PlainText)
        hdr.addWidget(self.status_pill)

        self.copy_btn = QPushButton("Copy")
        self.copy_btn.setObjectName("miniToolBtn")
        self.copy_btn.setCursor(Qt.PointingHandCursor)
        self.copy_btn.setFixedHeight(24)
        self.copy_btn.setEnabled(False)
        self.copy_btn.clicked.connect(self._copy_stats)
        hdr.addWidget(self.copy_btn)

        self.popout_btn = QPushButton("Pop Out")
        self.popout_btn.setObjectName("miniToolBtn")
        self.popout_btn.setCursor(Qt.PointingHandCursor)
        self.popout_btn.setFixedHeight(24)
        self.popout_btn.setEnabled(False)
        self.popout_btn.clicked.connect(lambda: self._host and self.popout_requested.emit(self._host))
        hdr.addWidget(self.popout_btn)
        root.addLayout(hdr)

        grid_frame = QFrame()
        grid_frame.setObjectName("inspectorGridFrame")
        grid = QGridLayout(grid_frame)
        grid.setContentsMargins(6, 6, 6, 6)
        grid.setSpacing(5)

        for idx, (label_text, key) in enumerate(self.METRIC_KEYS):
            r, c = idx // 4, idx % 4
            cell = QFrame()
            cell.setObjectName("inspectorCell")
            cl = QVBoxLayout(cell)
            cl.setContentsMargins(7, 4, 7, 4)
            cl.setSpacing(1)
            lbl = QLabel(label_text.upper())
            lbl.setObjectName("inspectorCellLabel")
            lbl.setTextFormat(Qt.PlainText)
            val = QLabel("—")
            val.setObjectName("inspectorCellValue")
            val.setTextFormat(Qt.PlainText)
            cl.addWidget(lbl)
            cl.addWidget(val)
            self._val_labels[key] = val
            grid.addWidget(cell, r, c)
        root.addWidget(grid_frame)

        self.meta_label = QLabel("Last Up: —   •   Last Down: —")
        self.meta_label.setObjectName("inspectorMeta")
        self.meta_label.setTextFormat(Qt.PlainText)
        root.addWidget(self.meta_label)

        self.timeline_text = QTextEdit()
        self.timeline_text.setObjectName("inspectorLog")
        self.timeline_text.setReadOnly(True)
        self.timeline_text.setPlaceholderText("Live probe stream for the selected host will appear here...")
        root.addWidget(self.timeline_text, 1)

    def set_dark(self, dark: bool):
        self._dark = dark
        self._last_pill_state = None
        t = _theme_tokens(dark)
        self.setStyleSheet(f"""
            QLabel#inspectorHostTitle {{
                color: {t["text_main"]};
                font-family: "Consolas", monospace;
                font-size: 13px;
                font-weight: 700;
            }}
            QFrame#inspectorGridFrame {{
                background-color: {t["bg_table"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 7px;
            }}
            QFrame#inspectorCell {{
                background-color: {t["bg_elevated"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 5px;
            }}
            QLabel#inspectorCellLabel {{
                color: {t["text_caption"]};
                font-size: 9px;
                font-weight: 700;
                letter-spacing: 0.4px;
            }}
            QLabel#inspectorCellValue {{
                color: {t["text_main"]};
                font-family: "Consolas", monospace;
                font-size: 12px;
                font-weight: 700;
            }}
            QLabel#inspectorMeta {{
                color: {t["text_muted"]};
                font-family: "Consolas", monospace;
                font-size: 10px;
            }}
            QTextEdit#inspectorLog {{
                background-color: {t["log_bg"]};
                color: {t["log_fg"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 6px;
                padding: 6px;
                font-family: "Consolas", monospace;
                font-size: 11px;
            }}
            QTextEdit#inspectorLog:focus {{
                border: 2px solid {t["border_focus"]};
            }}
            QPushButton#miniToolBtn {{
                background-color: {t["bg_elevated"]};
                color: {t["text_main"]};
                border: 1px solid {t["border_subtle"]};
                border-radius: 5px;
                font-size: 11px;
                font-weight: 600;
                padding: 2px 10px;
            }}
            QPushButton#miniToolBtn:hover {{
                background-color: {t["bg_hover"]};
                border-color: {t["border_highlight"]};
            }}
            QPushButton#miniToolBtn:focus {{
                border: 2px solid {t["border_focus"]};
            }}
            QPushButton#miniToolBtn:disabled {{
                color: {t["disabled_fg"]};
                background-color: {t["disabled_bg"]};
            }}
        """)
        if self._data is not None:
            self.refresh(self._data)
        else:
            self._update_status_pill("Idle")

    def _update_status_pill(self, status: str):
        state = (status, self._dark)
        if state == self._last_pill_state:
            return
        self._last_pill_state = state
        t = _theme_tokens(self._dark)
        if status == "Connected":
            col, bg, bd = t["status_ok"], "rgba(52, 211, 153, 0.14)" if self._dark else "#dcfce7", "rgba(52, 211, 153, 0.40)" if self._dark else "#86efac"
        elif status in ("Queued", "Idle", "—"):
            col, bg, bd = t["text_muted"], "rgba(155, 161, 171, 0.14)" if self._dark else "#f1f5f9", "rgba(155, 161, 171, 0.35)" if self._dark else "#cbd5e1"
        elif status in ("No ICMP Reply", "DNS Error"):
            col, bg, bd = t["status_warn"], "rgba(251, 191, 36, 0.14)" if self._dark else "#fef3c7", "rgba(251, 191, 36, 0.40)" if self._dark else "#f59e0b"
        else:
            col, bg, bd = t["status_err"], "rgba(251, 113, 133, 0.14)" if self._dark else "#ffe4e6", "rgba(251, 113, 133, 0.40)" if self._dark else "#fda4af"
        self.status_pill.setText(status)
        self.status_pill.setStyleSheet(
            f"background: {bg}; color: {col}; border: 1px solid {bd}; border-radius: 5px; "
            "font-weight: 700; font-size: 10px; padding: 2px 8px;"
        )

    def set_host(self, host: str | None, data: dict | None):
        self._host = host
        self._data = data
        if not host or not data:
            self.host_label.setText("Select a host row or legend entry")
            self.copy_btn.setEnabled(False)
            self.popout_btn.setEnabled(False)
            self._update_status_pill("—")
            for lbl in self._val_labels.values():
                lbl.setText("—")
            self.meta_label.setText("Last Up: —   •   Last Down: —")
            self.timeline_text.clear()
            return
        self.host_label.setText(host)
        self.copy_btn.setEnabled(True)
        self.popout_btn.setEnabled(True)
        self.refresh(data)

    def refresh(self, data: dict | None):
        if not data or not self._host:
            return
        self._data = data
        status = data.get("last_status") or "Queued"
        self._update_status_pill(status)

        sent, received, loss_pct, min_lat, max_lat, avg_lat = compute_host_stats(data)
        valid = [float(v) for v in data.get("latencies", []) if v is not None and v >= 0]
        if min_lat is None and valid:
            min_lat = min(valid)
            max_lat = max(valid)
            avg_lat = sum(valid) / len(valid)

        self._val_labels["sent"].setText(str(sent))
        self._val_labels["received"].setText(str(received))
        self._val_labels["loss"].setText(f"{loss_pct:.1f}%" if loss_pct is not None else "n/a")
        self._val_labels["fails"].setText(str(data.get("consecutive_fails", 0)))
        self._val_labels["max_streak"].setText(str(data.get("max_consecutive_fails", data.get("consecutive_fails", 0))))
        self._val_labels["down_events"].setText(str(data.get("down_events", 0)))

        if min_lat is not None and valid:
            p95 = calculate_percentile(valid, 95.0)
            p99 = calculate_percentile(valid, 99.0)
            jit = calculate_rfc3550_jitter(valid)
            self._val_labels["min"].setText(f"{min_lat:.2f} ms")
            self._val_labels["avg"].setText(f"{avg_lat:.2f} ms")
            self._val_labels["max"].setText(f"{max_lat:.2f} ms")
            self._val_labels["p95"].setText(f"{p95:.2f} ms")
            self._val_labels["p99"].setText(f"{p99:.2f} ms")
            self._val_labels["jitter"].setText(f"{jit:.2f} ms")
        else:
            for k in ("min", "avg", "max", "p95", "p99", "jitter"):
                self._val_labels[k].setText("—")

        last_up = data.get("last_up_time", "-")
        last_down = data.get("last_down_time", "-")
        err = data.get("last_error")
        meta = f"Last Up: {last_up}   •   Last Down: {last_down}"
        if err:
            meta += f"   •   Error: {err}"
        self.meta_label.setText(meta)

        logs = data.get("timeline_stats", [])
        new_text = "\n".join(logs[-80:]) if logs else "No timeline logs yet."
        if self.timeline_text.toPlainText() != new_text:
            sb = self.timeline_text.verticalScrollBar()
            at_bottom = sb.value() >= max(0, sb.maximum() - 4)
            self.timeline_text.setPlainText(new_text)
            if at_bottom:
                sb.setValue(sb.maximum())

    def _copy_stats(self):
        if not self._host or not self._data:
            return
        lines = [f"Host: {self._host} ({self._data.get('last_status') or 'Queued'})"]
        for title, key in self.METRIC_KEYS:
            lines.append(f"{title}: {self._val_labels[key].text()}")
        lines.append(self.meta_label.text())
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText("\n".join(lines))


# ---------------------------------------------------------------------------
# Card-like frame & Metric KPI widgets
# ---------------------------------------------------------------------------
class CardFrame(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("cardFrame")
        self.setFrameShape(QFrame.NoFrame)


class MetricCard(QFrame):
    """Compact high-density NOC KPI stat card with left accent bar."""

    def __init__(self, title: str, value: str = "—", subtitle: str = "", accent_color: str = "#5e6ad2", parent=None):
        super().__init__(parent)
        self.setObjectName("metricCard")
        self.setFrameShape(QFrame.NoFrame)
        self.accent_color = accent_color

        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        self.accent_bar = QFrame()
        self.accent_bar.setFixedWidth(3)
        self.accent_bar.setStyleSheet(
            f"background-color: {accent_color}; border-top-left-radius: 8px; border-bottom-left-radius: 8px;"
        )
        outer.addWidget(self.accent_bar)

        layout = QVBoxLayout()
        layout.setContentsMargins(10, 5, 10, 5)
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
        outer.addLayout(layout, 1)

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
