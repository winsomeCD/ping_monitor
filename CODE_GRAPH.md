# Code Graph — ping_monitor

> Cross-platform asynchronous ICMP reachability & latency telemetry desktop application built with **PySide6**, pure-Python telemetry/reporting core (`core.py`), and dual-engine `fping` / `AsyncICMPSession` / `icmplib` probing (`probes.py`).

---

## 1. System Architecture & Component Topology

```mermaid
flowchart TD
    subgraph App Controller & State Core
        MAIN["ping_monitor.py (PingMonitorApp: QMainWindow)"]
        CONF["ping_monitor_config.json (Atomic JSON Settings)"]
        CORE["core.py (Zero-Qt Telemetry State & Atomic TXT/CSV/XLSX Exporters)"]
        PROBES["probes.py (ProbeEngine, AsyncICMPSession, icmplib & DNSResolver)"]
    end

    subgraph User Interface Layout
        RIBBON["KPI Ribbon (MetricCard x4)"]
        CONFIG_BAR["2-Row Command Bar (Host Input, Import, Save, Parameters, Exports)"]
        TABLES["Live Telemetry Table & No ICMP Reply Table"]
        CHART["LatencyChart (20-Host QPainter Waveform Renderer)"]
        DIALOGS["HostDetailDialog & DNSIssuesDialog"]
    end

    subgraph Concurrency & Probing
        TASK["ProbeTask (QRunnable + ProbeSignals)"]
        ENG["ProbeEngine (Asyncio Orchestrator)"]
        BACKEND["Linux fping --json / POSIX AsyncICMPSession / Windows icmplib"]
    end

    MAIN --> CONF
    MAIN --> CORE
    MAIN --> PROBES
    MAIN --> RIBBON & CONFIG_BAR & TABLES & CHART & DIALOGS
    CONFIG_BAR -->|Start / Stop| TASK
    TASK --> ENG
    ENG --> BACKEND
    BACKEND -->>|Batched ProbeResult| TASK
    TASK -->>|batch_completed / finished| MAIN
    MAIN -->|record_probe_result| CORE
    MAIN -->|1s Controlled Refresh| TABLES & CHART & RIBBON
```

---

## 2. Symbol & Method Dictionary

| Class / Function | Module | Description |
| :--- | :--- | :--- |
| `PingMonitorApp` | `ping_monitor.py` | Main PySide6 window managing live telemetry tables, search filtering, config I/O, and report exports |
| `LatencyChart` | `ping_monitor.py` | Anti-aliased 20-host `QPainter` waveform canvas with stable per-host colors, `0.0ms` support, and `None` drop ticks |
| `HostDetailDialog` | `ping_monitor.py` | Live target inspector displaying lifetime min/max/avg, RFC 3550 jitter, dynamic down banner, and last-50 probe log |
| `DNSIssuesDialog` | `ping_monitor.py` | Isolated unresolved-hostname inspector with live filtering, clipboard copy, and CSV/TXT export |
| `SortableTableWidgetItem` | `ping_monitor.py` | $O(1)$ numeric-aware `QTableWidgetItem` writing `Qt.UserRole` sort keys before display updates |
| `create_host_record` / `record_probe_result` | `core.py` | Pure-Python telemetry state tracker (`None` packet-loss sentinel, lifetime latency stats, DNS/down timestamps) |
| `export_summary_txt` / `export_report_csv` / `export_report_xlsx` | `core.py` | Atomic TXT, CSV, and Excel exporters with CSV/XLSX formula-injection protection and row-limit guards |
| `ProbeEngine` / `ProbeTask` | `probes.py` | Asyncio probe coordinator (`fping --json`, `AsyncICMPSession`, `icmplib.async_ping`) and Qt `QRunnable` adapter |
| `AsyncICMPSession` | `probes.py` | Multiplexed dual-stack IPv4/IPv6 ICMP session with bound sockets, 4MB `SO_RCVBUF`, and payload token verification |
| `DNSResolver` | `probes.py` | TTL-cached dual-stack async DNS resolver with bounded stale-cache grace, negative-cache bypass on retry, and stop cancellation |

---

## 3. Test Coverage & Verification

- `tests/test_ping_monitor.py`: UI setup, atomic configuration validation, CSV/TXT host import, live sorting integrity, `0.0ms` vs `None` loss handling, and TXT/CSV/XLSX exports.
- `tests/test_probes.py`: Target/CIDR validation, RFC 3550 jitter & percentiles, `DNSResolver` caching & transient retry, `AsyncICMPSession` IPv6 sockaddr & Windows safety, `ProbeTask` concurrency & batching, and Zero-Qt headless verification.
