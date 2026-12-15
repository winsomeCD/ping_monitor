"""Pure-Python telemetry state, aggregation, and reporting core for ping_monitor (zero Qt)."""

from __future__ import annotations

import csv
import math
import os
import tempfile
import time
from collections import deque
from pathlib import Path

from probes import ProbeResult

MAX_LOG_ENTRIES = 1000
MAX_XLSX_PROBE_ROWS = 1_048_500
VALID_STATUSES = frozenset({
    "Connected",
    "No ICMP Reply",
    "DNS Error",
    "Permission Denied",
    "Probe Error",
    "Unreachable",
})


def sanitize_csv_cell(value: object) -> object:
    """Neutralize spreadsheet formula injection (DDE attacks) for exported CSVs."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        try:
            float(text)
            return value
        except ValueError:
            return "'" + text
    return value


def sanitize_xlsx_cell(value: object) -> object:
    """Neutralize formula injection in openpyxl cells while preserving None and numeric types."""
    if not isinstance(value, str) or not value:
        return value
    if value[0] in ("=", "+", "-", "@", "\t", "\r"):
        try:
            float(value)
            return value
        except ValueError:
            return "'" + value
    return value


def get_dns_detected_time(data: dict) -> str:
    """Return the best available detection timestamp for a DNS Error host record."""
    dns_ts = data.get("last_dns_error_time")
    if dns_ts and dns_ts != "-":
        return str(dns_ts)
    for _seq, ts, st, _det in reversed(data.get("log_rows", [])):
        if st == "DNS Error" and ts:
            return str(ts)
    down_ts = data.get("last_down_time")
    if down_ts and down_ts != "-":
        return str(down_ts)
    return "-"


def is_down_status(status: str | None) -> bool:
    return status in ("No ICMP Reply", "Unreachable")


def create_host_record(host: str, history_points: int = 60) -> dict:
    """Create initial per-host telemetry state dictionary."""
    return {
        "latencies": deque(maxlen=history_points),
        "latency_count": 0,
        "latency_sum": 0.0,
        "min_latency": None,
        "max_latency": None,
        "sent": 0,
        "checks": 0,
        "received": 0,
        "timeline_stats": [],
        "log_rows": [],
        "tree_id": host,
        "last_status": None,
        "last_error": None,
        "consecutive_fails": 0,
        "max_consecutive_fails": 0,
        "down_events": 0,
        "last_latency": None,
        "last_down_time": "-",
        "last_up_time": "-",
        "last_seen_time": "-",
        "last_dns_error_time": "-",
    }


def record_probe_result(
    data: dict,
    result: ProbeResult,
    max_log_entries: int = MAX_LOG_ENTRIES,
    timestamp: str | None = None,
) -> tuple[ProbeResult, int, float | None, str]:
    """Validate a ProbeResult, update host telemetry state in-place, and return normalized values."""
    if not isinstance(result, ProbeResult):
        result = ProbeResult("Probe Error", error="The probe returned an invalid result.")

    if result.status not in VALID_STATUSES:
        result = ProbeResult("Probe Error", error=f"Unknown probe status: {result.status!r}")
    elif result.status == "Connected" and (
        result.latency_ms is None
        or not isinstance(result.latency_ms, (int, float))
        or not math.isfinite(result.latency_ms)
        or result.latency_ms < 0
    ):
        result = ProbeResult("Probe Error", error="The probe returned an invalid latency value.")
    if not isinstance(result.packet_sent, bool):
        result = ProbeResult("Probe Error", error="The probe returned invalid send metadata.", packet_sent=False)
    elif result.status == "Connected" and not result.packet_sent:
        result = ProbeResult("Probe Error", error="A connected result must correspond to a sent packet.", packet_sent=False)
    elif result.status in {"DNS Error", "Permission Denied", "Probe Error"} and result.packet_sent:
        result = ProbeResult(result.status, error=result.error, packet_sent=False)

    data["checks"] = data.get("checks", data["sent"]) + 1
    if result.packet_sent:
        data["sent"] += 1
    sequence = data["checks"]
    ts = timestamp if timestamp is not None else time.strftime("%Y-%m-%d %H:%M:%S")
    status = result.status
    prev_status = data.get("last_status")
    data["last_status"] = status
    data["last_error"] = result.error
    data["last_seen_time"] = ts

    latency: float | None = None
    if status == "Connected" and result.latency_ms is not None and result.packet_sent:
        latency = result.latency_ms
        data["received"] += 1
        data["latencies"].append(latency)
        data["latency_count"] += 1
        data["latency_sum"] += latency
        data["min_latency"] = latency if data["min_latency"] is None else min(data["min_latency"], latency)
        data["max_latency"] = latency if data["max_latency"] is None else max(data["max_latency"], latency)
        data["consecutive_fails"] = 0
        data["last_latency"] = latency
        data["last_up_time"] = ts
        latency_text = f"{latency:.2f} ms"
        timeline = f"[{ts}] Seq {sequence}: Success — Latency {latency:.2f} ms"
        log_result = (sequence, ts, "Success", latency)
    else:
        if result.packet_sent:
            data["latencies"].append(None)
        data["consecutive_fails"] += 1
        data["max_consecutive_fails"] = max(data.get("max_consecutive_fails", 0), data["consecutive_fails"])
        data["last_latency"] = None
        if is_down_status(status):
            data["last_down_time"] = ts
            if not is_down_status(prev_status):
                data["down_events"] = data.get("down_events", 0) + 1
        elif status == "DNS Error":
            data["last_dns_error_time"] = ts
        latency_text = "—"
        error_text = f" — {result.error}" if result.error else ""
        timeline = f"[{ts}] Seq {sequence}: FAILED — {status}{error_text}"
        detail_msg = result.error or ("No ICMP reply before timeout" if is_down_status(status) else "")
        log_result = (sequence, ts, status, detail_msg)

    data["timeline_stats"].append(timeline)
    data["log_rows"].append(log_result)
    del data["timeline_stats"][:-max_log_entries]
    del data["log_rows"][:-max_log_entries]

    return result, sequence, latency, latency_text


def compute_host_stats(
    data: dict,
) -> tuple[int, int, float | None, float | None, float | None, float | None]:
    """Compute (sent, received, loss_pct, min_lat, max_lat, avg_lat) for a host record."""
    sent = data["sent"]
    received = data["received"]
    loss_pct = round(((sent - received) / sent) * 100, 1) if sent > 0 else None
    latency_count = data.get("latency_count", 0)
    if latency_count:
        min_lat = data["min_latency"]
        max_lat = data["max_latency"]
        avg_lat = round(data["latency_sum"] / latency_count, 2)
    else:
        min_lat = max_lat = avg_lat = None
    return sent, received, loss_pct, min_lat, max_lat, avg_lat


def build_summary_info(data_snapshot: dict, is_monitoring: bool = False) -> dict:
    """Build aggregate summary metrics across all targets."""
    statuses = [data.get("last_status") for data in data_snapshot.values()]
    total_sent = sum(data.get("sent", 0) for data in data_snapshot.values())
    total_received = sum(data.get("received", 0) for data in data_snapshot.values())
    latency_samples = sum(data.get("latency_count", 0) for data in data_snapshot.values())
    latency_sum = sum(data.get("latency_sum", 0.0) for data in data_snapshot.values())
    minima = [
        data.get("min_latency") for data in data_snapshot.values()
        if data.get("min_latency") is not None
    ]
    maxima = [
        data.get("max_latency") for data in data_snapshot.values()
        if data.get("max_latency") is not None
    ]
    loss_pct = (
        round((total_sent - total_received) / total_sent * 100, 1)
        if total_sent else None
    )
    return {
        "Report generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "Monitoring state": "Monitoring" if is_monitoring else "Stopped",
        "Target status counts based on": "Each target's latest probe result",
        "Total targets": len(data_snapshot),
        "Targets responding to ICMP": sum(status == "Connected" for status in statuses),
        "Targets with no ICMP reply": sum(is_down_status(status) for status in statuses),
        "DNS errors": sum(status == "DNS Error" for status in statuses),
        "Permission errors": sum(status == "Permission Denied" for status in statuses),
        "Probe errors": sum(status == "Probe Error" for status in statuses),
        "Awaiting first result": sum(status is None for status in statuses),
        "Completed checks": sum(
            data.get("checks", data.get("sent", 0)) for data in data_snapshot.values()
        ),
        "ICMP requests sent": total_sent,
        "ICMP replies received": total_received,
        "ICMP packet loss (%)": loss_pct if loss_pct is not None else "N/A",
        "Latency samples": latency_samples,
        "Minimum latency (ms)": min(minima) if minima else "N/A",
        "Average latency (ms)": round(latency_sum / latency_samples, 2) if latency_samples else "N/A",
        "Maximum latency (ms)": max(maxima) if maxima else "N/A",
    }


def export_summary_txt(
    data_snapshot: dict,
    file_path: str | Path,
    is_monitoring: bool = False,
) -> Path:
    """Write human-readable 4-section performance summary TXT report."""
    out_path = Path(file_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    summary_info = build_summary_info(data_snapshot, is_monitoring=is_monitoring)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=out_path.parent,
            prefix=f".{out_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as f:
            tmp_path = Path(f.name)
            f.write("=" * 70 + "\n")
            f.write("             NETWORK PERFORMANCE SUMMARY REPORT\n")
            f.write(f"             Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 70 + "\n\n")

            f.write("[1. SUMMARY INFO]\n")
            f.write("-" * 50 + "\n")
            for metric, value in summary_info.items():
                f.write(f"{metric:<34}: {value}\n")
            f.write("\n")

            f.write("[2. HOST AGGREGATE METRICS]\n")
            f.write("-" * 80 + "\n")
            f.write(
                f"{'Target Host':<20} | {'Sent':<6} | {'Recv':<6} | {'Loss %':<8} | "
                f"{'Min':<9} | {'Max':<9} | {'Avg':<9}\n"
            )
            f.write("-" * 80 + "\n")

            for host, data in data_snapshot.items():
                sent, received, loss_pct, min_lat, max_lat, avg_lat = compute_host_stats(data)
                if min_lat is None:
                    min_s, max_s, avg_s = "-", "-", "-"
                else:
                    min_s, max_s, avg_s = f"{min_lat}ms", f"{max_lat}ms", f"{avg_lat}ms"
                loss_text = f"{loss_pct}%" if loss_pct is not None else "n/a"
                f.write(
                    f"{host:<20} | {sent:<6} | {received:<6} | {loss_text:<8} | "
                    f"{min_s:<9} | {max_s:<9} | {avg_s:<9}\n"
                )
            f.write("-" * 80 + "\n\n")

            f.write("[3. TARGETS WITHOUT AN ICMP REPLY]\n")
            f.write("-" * 50 + "\n")
            down_now = [
                h for h, d in data_snapshot.items() if is_down_status(d.get("last_status"))
            ]
            prior_loss_hosts = [
                h for h, d in data_snapshot.items()
                if not is_down_status(d.get("last_status"))
                and (
                    (d.get("last_down_time") and d.get("last_down_time") != "-")
                    or any(is_down_status(r[2]) for r in d.get("log_rows", []))
                )
            ]
            if down_now or prior_loss_hosts:
                for h in down_now:
                    f.write(
                        f"• {h} (last failed: {data_snapshot[h].get('last_down_time', '-')})\n"
                    )
                for h in prior_loss_hosts:
                    d = data_snapshot[h]
                    sent = d.get("sent", 0)
                    recv = d.get("received", 0)
                    loss = round((sent - recv) / sent * 100, 1) if sent else 0.0
                    cur_status = d.get("last_status") or "Queued"
                    badge = "[Recovered]" if cur_status == "Connected" else f"[Current: {cur_status}]"
                    f.write(
                        f"• {h} {badge} (last failed: {d.get('last_down_time', '-')}, packet loss: {loss}%)\n"
                    )
            else:
                f.write("No target recorded an ICMP timeout. Web-service health is not tested.\n")
            f.write("\n")

            dns_failures = [
                (h, d) for h, d in data_snapshot.items() if d.get("last_status") == "DNS Error"
            ]
            if dns_failures:
                f.write("[4. UNRESOLVED DNS HOSTNAMES]\n")
                f.write("-" * 50 + "\n")
                for h, d in dns_failures:
                    err = d.get("last_error") or "Name resolution failed"
                    t = get_dns_detected_time(d)
                    f.write(f"• {h:<25} | Detected: {t} | Error: {err}\n")
                f.write("\n")

            timeline_sec = 5 if dns_failures else 4
            f.write(f"[{timeline_sec}. DETAILED SEQUENCE TIMELINES]\n")
            for host, data in data_snapshot.items():
                f.write(f"\n# Stream: {host}\n")
                f.write("-" * 50 + "\n")
                if data.get("timeline_stats"):
                    for log_entry in data["timeline_stats"]:
                        f.write(log_entry + "\n")
                elif data.get("log_rows"):
                    for seq, ts, st, det in data["log_rows"]:
                        if st == "Success":
                            lat = f"{float(det):.2f} ms" if isinstance(det, (int, float)) else f"{det} ms"
                            f.write(f"[{ts}] Seq {seq}: Success — Latency {lat}\n")
                        else:
                            err = f" — {det}" if det else ""
                            f.write(f"[{ts}] Seq {seq}: FAILED — {st}{err}\n")
        os.replace(tmp_path, out_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    return out_path


def _style_workbook_table(sheet, header_row: int = 1) -> None:
    from openpyxl.styles import Alignment, Font, PatternFill

    sheet.freeze_panes = f"A{header_row + 1}"
    sheet.sheet_view.showGridLines = False
    if sheet.max_row >= header_row and sheet.max_column:
        sheet.auto_filter.ref = (
            f"A{header_row}:{sheet.cell(sheet.max_row, sheet.max_column).coordinate}"
        )
    for cell in sheet[header_row]:
        cell.fill = PatternFill("solid", fgColor="1F4E78")
        cell.font = Font(color="FFFFFF", bold=True)
        cell.alignment = Alignment(vertical="center")


def export_report_xlsx(
    data_snapshot: dict,
    file_path: str | Path,
    is_monitoring: bool = False,
    title: str = "Ping Monitor Summary Info",
) -> Path:
    """Export telemetry summary, host details, and probe log to Excel."""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill

    out_path = Path(file_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    summary_info = build_summary_info(data_snapshot, is_monitoring=is_monitoring)

    def _append_safe(sheet, row_values: list):
        sheet.append([sanitize_xlsx_cell(v) for v in row_values])

    workbook = Workbook()
    summary_sheet = workbook.active
    summary_sheet.title = "Summary Info"
    summary_sheet.merge_cells("A1:B1")
    summary_sheet["A1"] = sanitize_xlsx_cell(title)
    summary_sheet["A1"].font = Font(size=16, bold=True, color="FFFFFF")
    summary_sheet["A1"].fill = PatternFill("solid", fgColor="17365D")
    summary_sheet["A1"].alignment = Alignment(vertical="center")
    summary_sheet.row_dimensions[1].height = 28
    _append_safe(summary_sheet, ["Generated", summary_info["Report generated"]])
    _append_safe(summary_sheet, ["Monitoring state", summary_info["Monitoring state"]])
    summary_sheet.append([])
    summary_sheet.append(["Metric", "Value"])
    for metric, value in summary_info.items():
        if metric not in {"Report generated", "Monitoring state"}:
            _append_safe(summary_sheet, [metric, value])
    _style_workbook_table(summary_sheet, header_row=4)
    summary_sheet.column_dimensions["A"].width = 34
    summary_sheet.column_dimensions["B"].width = 24

    host_sheet = workbook.create_sheet("Host Details")
    host_sheet.append([
        "Host", "Last Status", "Checks", "ICMP Sent", "ICMP Received",
        "Loss %", "Min ms", "Max ms", "Avg ms", "Consecutive Failures",
        "Last No Reply",
    ])
    for host, data in data_snapshot.items():
        sent, received, loss, minimum, maximum, average = compute_host_stats(data)
        _append_safe(host_sheet, [
            host, data.get("last_status") or "Awaiting first result",
            data.get("checks", sent), sent, received,
            loss if loss is not None else "N/A",
            minimum if minimum is not None else "N/A",
            maximum if maximum is not None else "N/A",
            average if average is not None else "N/A",
            data.get("consecutive_fails", 0), data.get("last_down_time", "-"),
        ])
    _style_workbook_table(host_sheet)
    host_sheet.column_dimensions["A"].width = 30
    host_sheet.column_dimensions["B"].width = 24
    for column in "CDEFGHIJ":
        host_sheet.column_dimensions[column].width = 18
    host_sheet.column_dimensions["K"].width = 22

    probe_sheet = workbook.create_sheet("Probe Details")
    probe_sheet.append(["Host", "Sequence", "Timestamp", "Status", "Latency ms", "Details"])
    probe_row_count = 1
    truncated = False
    for host, data in data_snapshot.items():
        for sequence, timestamp, status, details in data.get("log_rows", []):
            if probe_row_count >= MAX_XLSX_PROBE_ROWS:
                truncated = True
                break
            probe_details = "" if status == "Success" else (
                details or ("No ICMP reply before timeout" if is_down_status(status) else "")
            )
            _append_safe(probe_sheet, [
                host, sequence, timestamp,
                "Connected" if status == "Success" else status,
                details if status == "Success" else None,
                probe_details,
            ])
            probe_row_count += 1
        if truncated:
            break
    if truncated:
        _append_safe(probe_sheet, [
            "[TRUNCATED]", None, time.strftime("%Y-%m-%d %H:%M:%S"),
            "Info", None, f"Probe log capped at {MAX_XLSX_PROBE_ROWS} rows due to Excel worksheet limit.",
        ])
    _style_workbook_table(probe_sheet)
    for column, width in {"A": 30, "B": 12, "C": 22, "D": 24, "E": 16, "F": 50}.items():
        probe_sheet.column_dimensions[column].width = width

    dns_failures = [
        (host, data) for host, data in data_snapshot.items() if data.get("last_status") == "DNS Error"
    ]
    if dns_failures:
        dns_sheet = workbook.create_sheet("DNS Failures")
        dns_sheet.append(["Target Hostname", "Status", "Detected At", "Error Details"])
        for host, data in dns_failures:
            _append_safe(dns_sheet, [
                host,
                "DNS Error",
                get_dns_detected_time(data),
                data.get("last_error") or "Name resolution failed",
            ])
        _style_workbook_table(dns_sheet)
        dns_sheet.column_dimensions["A"].width = 30
        dns_sheet.column_dimensions["B"].width = 16
        dns_sheet.column_dimensions["C"].width = 22
        dns_sheet.column_dimensions["D"].width = 50

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=out_path.parent,
            prefix=f".{out_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
        workbook.save(tmp_path)
        os.replace(tmp_path, out_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    return out_path


def export_report_csv(data_snapshot: dict, file_path: str | Path) -> Path:
    """Export DDE-sanitized CSV report with Summary, No ICMP Reply, DNS Failures, and Probe sections."""
    out_path = Path(file_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            newline="",
            encoding="utf-8-sig",
            dir=out_path.parent,
            prefix=f".{out_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as f:
            tmp_path = Path(f.name)
            fieldnames = [
                "Section", "Host", "Sequence", "Status", "Sent", "Received",
                "Loss_Pct", "Latency_ms", "Min_ms", "Max_ms", "Avg_ms",
                "Consecutive_Fails", "Last_Down_At", "Timestamp", "Details",
            ]
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            def write_sanitized_row(row_dict):
                writer.writerow({k: sanitize_csv_cell(v) for k, v in row_dict.items()})

            generated = time.strftime("%Y-%m-%d %H:%M:%S")
            for host, data in data_snapshot.items():
                sent, received, loss_pct, min_lat, max_lat, avg_lat = compute_host_stats(data)
                write_sanitized_row({
                    "Section": "Summary",
                    "Host": host,
                    "Status": data.get("last_status") or "-",
                    "Sent": sent,
                    "Received": received,
                    "Loss_Pct": loss_pct if loss_pct is not None else "",
                    "Min_ms": min_lat if min_lat is not None else "",
                    "Max_ms": max_lat if max_lat is not None else "",
                    "Avg_ms": avg_lat if avg_lat is not None else "",
                    "Consecutive_Fails": data.get("consecutive_fails", 0),
                    "Last_Down_At": data.get("last_down_time", "-"),
                    "Timestamp": generated,
                })
                had_no_reply = (
                    is_down_status(data.get("last_status"))
                    or (data.get("last_down_time") and data.get("last_down_time") != "-")
                    or any(is_down_status(r[2]) for r in data.get("log_rows", []))
                )
                if had_no_reply:
                    cur_status = data.get("last_status")
                    is_currently_down = is_down_status(cur_status)
                    if is_currently_down:
                        status_val = cur_status
                        details_val = data.get("last_error") or "Host currently down"
                    elif cur_status == "Connected":
                        status_val = "No ICMP Reply (Recovered)"
                        details_val = data.get("last_error") or "Host recovered after packet loss"
                    else:
                        status_val = f"Prior No ICMP Reply ({cur_status or 'Queued'})"
                        details_val = data.get("last_error") or f"Prior ICMP timeout; current status: {cur_status or 'Queued'}"
                    write_sanitized_row({
                        "Section": "No ICMP Reply",
                        "Host": host,
                        "Status": status_val,
                        "Consecutive_Fails": data.get("consecutive_fails", 0),
                        "Last_Down_At": data.get("last_down_time", "-"),
                        "Details": details_val,
                    })
                if data.get("last_status") == "DNS Error":
                    write_sanitized_row({
                        "Section": "DNS Failures",
                        "Host": host,
                        "Status": "DNS Error",
                        "Consecutive_Fails": data.get("consecutive_fails", 0),
                        "Last_Down_At": get_dns_detected_time(data),
                        "Timestamp": generated,
                        "Details": data.get("last_error") or "Name resolution failed",
                    })
                for sequence, timestamp, status, details in data.get("log_rows", []):
                    probe_details = "" if status == "Success" else (
                        details or ("No ICMP reply before timeout" if is_down_status(status) else "")
                    )
                    write_sanitized_row({
                        "Section": "Probe",
                        "Host": host,
                        "Sequence": sequence,
                        "Status": status,
                        "Latency_ms": details if status == "Success" else "",
                        "Timestamp": timestamp,
                        "Details": probe_details,
                    })
        os.replace(tmp_path, out_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    return out_path

