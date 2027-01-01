"""Reusable PySide6 widgets, theme tokens, icons, and chart components for ping_monitor."""

from __future__ import annotations

import math
import os
import re
import tempfile
from pathlib import Path

from PySide6.QtCore import Qt, Signal, QPointF, QRectF
from PySide6.QtGui import (
    QBrush, QColor, QFont, QFontDatabase, QFontMetrics, QIcon,
    QLinearGradient, QPainter, QPainterPath, QPen, QPixmap, QPolygonF,
)
from PySide6.QtWidgets import (
    QApplication, QFrame, QGridLayout, QHBoxLayout, QLabel, QPushButton,
    QStyle, QStyledItemDelegate, QStyleOptionViewItem, QTableWidgetItem,
    QTextEdit, QVBoxLayout, QWidget,
)

from core import compute_host_stats, is_down_status
from probes import calculate_percentile, calculate_rfc3550_jitter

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

