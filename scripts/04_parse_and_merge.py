#!/usr/bin/env python3
"""Parse raw logcat & strace logs, merge with static features on SHA-256, enforce NaN rules, and save schema."""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path("/home/hardalkavun/mobil-proje")
OFFICIAL_CLASSES = ["Benign", "Adware", "Banking", "SMS", "Riskware"]

TRACED_SYSCALLS = [
    "openat",
    "read",
    "write",
    "unlinkat",
    "renameat",
    "fchmodat",
    "socket",
    "connect",
    "sendto",
    "sendmsg",
    "recvfrom",
    "recvmsg",
    "bind",
    "execve",
    "execveat",
    "clone",
    "kill",
    "ptrace",
]

LOGCAT_LINE_RE = re.compile(
    r"^(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+\d+\s+\d+\s+([VDIWEF])\s+([^:]+?):"
)
STRACE_TS_RE = re.compile(r"^(?:\[pid\s+(\d+)\]\s+)?(\d{2}:\d{2}:\d{2}\.\d+)\s+([a-zA-Z0-9_]+)\(")
IPV4_OPT_RE = re.compile(r'inet_addr\("([^"]+)"\)')
IPV6_OPT_RE = re.compile(r'inet_pton\(AF_INET6,\s*"([^"]+)"')
PORT_RE = re.compile(r"htons\((\d+)\)")
FAILED_SC_RE = re.compile(r"=\s*-1\s+E[A-Z0-9]+")

LOGCAT_KEYWORDS: dict[str, tuple[str, ...]] = {
    "dyn_lc_kw_ad_sdk": ("adview", "interstitial", "admob", "gms.ads", "app_sdk", "unityads", "applovin", "adrequest"),
    "dyn_lc_kw_sms_telephony": ("sms", "smsmanager", "telephony", "pdu", "sendtextmessage", "icc", "carrier"),
    "dyn_lc_kw_network": ("http", "socket", "unknownhost", "connect", "ssl", "okhttp", "webview", "urlconnection", "dns"),
    "dyn_lc_kw_overlay_access": ("accessibility", "system_alert_window", "overlay", "windowmanager", "performglobalaction"),
    "dyn_lc_kw_crypto_dex": ("dexclassloader", "cipher", "aes", "decrypt", "encrypt", "loaddex", "dynamic"),
    "dyn_lc_kw_privacy": ("location", "contacts", "call_log", "imei", "subscriberid", "getdeviceid", "camera", "record_audio"),
    "dyn_lc_kw_evasion_root": ("supersu", "magisk", "/system/bin/su", "emulator", "goldfish", "ranchu", "qemu"),
}

LOGCAT_FEATURE_KEYS = [
    "dyn_lc_total_lines",
    "dyn_lc_v_count",
    "dyn_lc_d_count",
    "dyn_lc_i_count",
    "dyn_lc_w_count",
    "dyn_lc_e_count",
    "dyn_lc_f_count",
    "dyn_lc_error_ratio",
    "dyn_lc_unique_tags",
    "dyn_lc_fatal_exception_count",
    "dyn_lc_security_exception_count",
    "dyn_lc_anr_count",
    *LOGCAT_KEYWORDS.keys(),
]

STRACE_FEATURE_KEYS = [
    "dyn_st_total_syscalls",
    "dyn_st_unique_pids",
    *[f"dyn_st_sc_{sc}" for sc in TRACED_SYSCALLS],
    "dyn_st_inet_socket_count",
    "dyn_st_inet_connect_count",
    "dyn_st_unique_remote_ips",
    "dyn_st_port_80_443_count",
    "dyn_st_port_53_dns_count",
    "dyn_st_exec_shell_count",
    "dyn_st_evasion_probe_count",
    "dyn_st_sensitive_file_open_count",
    "dyn_st_failed_syscall_count",
    "dyn_st_syscall_rate_per_sec",
]

RUNTIME_FEATURE_KEYS = [
    "dyn_run_monkey_events",
    "dyn_run_duration_sec",
    "dyn_run_avg_cpu_pct",
    "dyn_run_max_mem_mb",
]

IGNORED_IPS = {"127.0.0.1", "::1", "0.0.0.0", "::", ""}


def _parse_logcat_ts(ts_str: str) -> float | None:
    try:
        dt = datetime.strptime(f"2024-{ts_str}", "%Y-%m-%d %H:%M:%S.%f")
        return dt.timestamp()
    except ValueError:
        return None


def _parse_strace_ts(ts_str: str) -> float | None:
    try:
        parts = ts_str.split(":")
        h, m, s = int(parts[0]), int(parts[1]), float(parts[2])
        return h * 3600.0 + m * 60.0 + s
    except (ValueError, IndexError):
        return None


def empty_logcat_features() -> dict[str, Any]:
    return {k: "" for k in LOGCAT_FEATURE_KEYS}


def empty_strace_features() -> dict[str, Any]:
    return {k: "" for k in STRACE_FEATURE_KEYS}


def parse_logcat_file(path: Path, max_elapsed_sec: float | None = None) -> dict[str, Any]:
    """Parse PID-filtered logcat output into numeric features (blank/NaN if missing/empty)."""
    if not path.is_file():
        return empty_logcat_features()

    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    if not lines:
        return empty_logcat_features()

    t0: float | None = None
    total_lines = 0
    levels = Counter()
    tags: set[str] = set()
    fatal_count = 0
    sec_exc_count = 0
    anr_count = 0
    kw_counts = Counter()

    for line in lines:
        m = LOGCAT_LINE_RE.match(line)
        if m:
            ts = _parse_logcat_ts(m.group(1))
            if ts is not None:
                if t0 is None:
                    t0 = ts
                elapsed = ts - t0
                if elapsed < 0:
                    elapsed += 86400.0
                if max_elapsed_sec is not None and elapsed > max_elapsed_sec:
                    break
            levels[m.group(2)] += 1
            tags.add(m.group(3).strip())
        elif line.startswith("--------- beginning of"):
            continue

        total_lines += 1
        lower = line.lower()
        if "fatal exception" in lower:
            fatal_count += 1
        if "securityexception" in lower:
            sec_exc_count += 1
        if "anr in " in lower or "application not responding" in lower:
            anr_count += 1
        for kw_key, needles in LOGCAT_KEYWORDS.items():
            if any(n in lower for n in needles):
                kw_counts[kw_key] += 1

    if total_lines == 0:
        return empty_logcat_features()

    err_plus_fatal = levels["E"] + levels["F"]
    res: dict[str, Any] = {
        "dyn_lc_total_lines": total_lines,
        "dyn_lc_v_count": levels["V"],
        "dyn_lc_d_count": levels["D"],
        "dyn_lc_i_count": levels["I"],
        "dyn_lc_w_count": levels["W"],
        "dyn_lc_e_count": levels["E"],
        "dyn_lc_f_count": levels["F"],
        "dyn_lc_error_ratio": round(err_plus_fatal / total_lines, 4),
        "dyn_lc_unique_tags": len(tags),
        "dyn_lc_fatal_exception_count": fatal_count,
        "dyn_lc_security_exception_count": sec_exc_count,
        "dyn_lc_anr_count": anr_count,
    }
    for kw_key in LOGCAT_KEYWORDS:
        res[kw_key] = kw_counts[kw_key]
    return res


def parse_strace_file(path: Path, max_elapsed_sec: float | None = None) -> dict[str, Any]:
    """Parse PID-filtered strace output into syscall, network, and evasion features."""
    if not path.is_file():
        return empty_strace_features()

    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    if len(lines) <= 1:
        return empty_strace_features()

    t0: float | None = None
    last_elapsed = 0.0
    total_syscalls = 0
    pids: set[str] = set()
    sc_counts = Counter()
    inet_socket_count = 0
    inet_connect_count = 0
    remote_ips: set[str] = set()
    port_80_443 = 0
    port_53 = 0
    exec_shell = 0
    evasion_probes = 0
    sensitive_opens = 0
    failed_syscalls = 0

    for line in lines:
        if "Operation not permitted" in line:
            return empty_strace_features()
        m = STRACE_TS_RE.match(line)
        if not m:
            continue

        pid_str, ts_str, sc_name = m.group(1), m.group(2), m.group(3)
        ts = _parse_strace_ts(ts_str)
        if ts is not None:
            if t0 is None:
                t0 = ts
            elapsed = ts - t0
            if elapsed < 0:
                elapsed += 86400.0
            if max_elapsed_sec is not None and elapsed > max_elapsed_sec:
                break
            last_elapsed = max(last_elapsed, elapsed)

        total_syscalls += 1
        if pid_str:
            pids.add(pid_str)
        sc_counts[sc_name] += 1

        if FAILED_SC_RE.search(line):
            failed_syscalls += 1

        lower = line.lower()

        if sc_name == "socket" and ("af_inet" in lower):
            inet_socket_count += 1
        elif sc_name == "connect" and ("af_inet" in lower):
            inet_connect_count += 1

        for ip_match in IPV4_OPT_RE.findall(line):
            ip_clean = ip_match.strip()
            if ip_clean not in IGNORED_IPS:
                remote_ips.add(ip_clean)
        for ip6_match in IPV6_OPT_RE.findall(line):
            ip_clean = ip6_match.strip()
            if ip_clean.startswith("::ffff:"):
                ip_clean = ip_clean[len("::ffff:") :]
            if ip_clean not in IGNORED_IPS:
                remote_ips.add(ip_clean)

        for port_str in PORT_RE.findall(line):
            if port_str in ("80", "443"):
                port_80_443 += 1
            elif port_str == "53":
                port_53 += 1

        if sc_name in ("execve", "execveat"):
            if any(sh in lower for sh in ("/sh\"", "\"sh\"", "/toybox", "/busybox", "/su\"")):
                exec_shell += 1
            if any(ev in lower for ev in ("getprop", "su\"", "magisk")):
                evasion_probes += 1

        if any(ev in lower for ev in ("/proc/cpuinfo", "/system/bin/su", "/system/xbin/su", "qemu", "goldfish", "ranchu", "ro.kernel.qemu")):
            evasion_probes += 1

        if sc_name == "openat" and any(
            sens in lower
            for sens in ("/sdcard", "/storage", "contacts", "telephony", "sms", "accounts", "/proc/", "/system/bin")
        ):
            sensitive_opens += 1

    if total_syscalls == 0:
        return empty_strace_features()

    span = max(1.0, last_elapsed)
    res: dict[str, Any] = {
        "dyn_st_total_syscalls": total_syscalls,
        "dyn_st_unique_pids": len(pids),
    }
    for sc in TRACED_SYSCALLS:
        res[f"dyn_st_sc_{sc}"] = sc_counts[sc]

    res.update(
        {
            "dyn_st_inet_socket_count": inet_socket_count,
            "dyn_st_inet_connect_count": inet_connect_count,
            "dyn_st_unique_remote_ips": len(remote_ips),
            "dyn_st_port_80_443_count": port_80_443,
            "dyn_st_port_53_dns_count": port_53,
            "dyn_st_exec_shell_count": exec_shell,
            "dyn_st_evasion_probe_count": evasion_probes,
            "dyn_st_sensitive_file_open_count": sensitive_opens,
            "dyn_st_failed_syscall_count": failed_syscalls,
            "dyn_st_syscall_rate_per_sec": round(total_syscalls / span, 2),
        }
    )
    return res


def parse_dynamic_row(
    *,
    sha256: str,
    label: str,
    manifest_row: dict[str, str],
    logs_dir: Path,
    max_elapsed_sec: float | None = None,
) -> dict[str, Any]:
    """Build one dynamic feature row enforcing NaN (blank) discipline for unmeasured streams."""
    status = manifest_row.get("status", "FAILED")
    error_reason = manifest_row.get("error_reason", "")

    row: dict[str, Any] = {
        "sha256": sha256,
        "label": label,
        "dynamic_status": status,
        "dynamic_error_reason": error_reason,
    }

    if status == "FAILED":
        row.update(empty_logcat_features())
        row.update(empty_strace_features())
        for rk in RUNTIME_FEATURE_KEYS:
            row[rk] = ""
        return row

    lc_feats = parse_logcat_file(logs_dir / f"{sha256}_logcat.txt", max_elapsed_sec=max_elapsed_sec)
    st_feats = parse_strace_file(logs_dir / f"{sha256}_strace.log", max_elapsed_sec=max_elapsed_sec)
    row.update(lc_feats)
    row.update(st_feats)

    row["dyn_run_monkey_events"] = manifest_row.get("monkey_events_injected", "")
    row["dyn_run_duration_sec"] = manifest_row.get("duration_sec", "")
    row["dyn_run_avg_cpu_pct"] = manifest_row.get("avg_cpu_pct", "")
    row["dyn_run_max_mem_mb"] = manifest_row.get("max_mem_mb", "")
    return row


def read_csv_by_sha(path: Path) -> tuple[list[str], dict[str, dict[str, str]]]:
    with path.open("r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        fields = list(reader.fieldnames or [])
        by_sha = {row["sha256"]: row for row in reader if row.get("sha256")}
    return fields, by_sha


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Parse dynamic logs, merge static+dynamic features on SHA-256, and save feature schema."
    )
    parser.add_argument("--inventory-csv", type=Path, default=PROJECT_ROOT / "data" / "inventory.csv")
    parser.add_argument("--static-csv", type=Path, default=PROJECT_ROOT / "data" / "static_features.csv")
    parser.add_argument("--manifest-csv", type=Path, default=PROJECT_ROOT / "data" / "dynamic_run_manifest.csv")
    parser.add_argument("--logs-dir", type=Path, default=PROJECT_ROOT / "data" / "dynamic_logs")
    parser.add_argument("--dynamic-csv", type=Path, default=PROJECT_ROOT / "data" / "dynamic_features.csv")
    parser.add_argument("--hybrid-csv", type=Path, default=PROJECT_ROOT / "data" / "hybrid_dataset.csv")
    parser.add_argument("--failed-csv", type=Path, default=PROJECT_ROOT / "data" / "failed_or_partial.csv")
    parser.add_argument("--schema-json", type=Path, default=PROJECT_ROOT / "models" / "feature_schema.json")
    parser.add_argument(
        "--max-elapsed-sec",
        type=float,
        default=None,
        help="Optional timestamp cutoff in seconds (e.g. 60, 180, 300) for duration ablation.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    for required in (args.inventory_csv, args.static_csv, args.manifest_csv):
        if not required.is_file():
            print(f"[ERROR] Missing required input file: {required}", file=sys.stderr)
            return 1

    _, inv_by_sha = read_csv_by_sha(args.inventory_csv)
    static_fields, static_by_sha = read_csv_by_sha(args.static_csv)
    _, manifest_by_sha = read_csv_by_sha(args.manifest_csv)

    static_feature_cols = [c for c in static_fields if c.startswith("static_") and c not in ("static_status", "static_error_reason")]
    dynamic_fields = [
        "sha256",
        "label",
        "dynamic_status",
        "dynamic_error_reason",
        *LOGCAT_FEATURE_KEYS,
        *STRACE_FEATURE_KEYS,
        *RUNTIME_FEATURE_KEYS,
    ]

    dynamic_rows: list[dict[str, Any]] = []
    hybrid_rows: list[dict[str, Any]] = []
    failed_or_partial_rows: list[dict[str, Any]] = []

    hybrid_meta_cols = ["sha256", "label", "package_name", "cert_sha256", "abis", "static_status", "dynamic_status", "error_reason"]
    all_feature_cols = [*static_feature_cols, *LOGCAT_FEATURE_KEYS, *STRACE_FEATURE_KEYS, *RUNTIME_FEATURE_KEYS]
    hybrid_fields = [*hybrid_meta_cols, *all_feature_cols]

    for sha, man_row in sorted(manifest_by_sha.items(), key=lambda kv: (kv[1].get("label", ""), kv[0])):
        inv_row = inv_by_sha.get(sha, {})
        st_row = static_by_sha.get(sha, {})
        label = man_row.get("label") or inv_row.get("label") or st_row.get("label", "")

        dyn_row = parse_dynamic_row(
            sha256=sha,
            label=label,
            manifest_row=man_row,
            logs_dir=args.logs_dir,
            max_elapsed_sec=args.max_elapsed_sec,
        )
        dynamic_rows.append(dyn_row)

        static_status = st_row.get("static_status", "FAILED")
        dynamic_status = dyn_row["dynamic_status"]
        reasons = [r for r in (st_row.get("static_error_reason", ""), dyn_row["dynamic_error_reason"]) if r]

        merged: dict[str, Any] = {
            "sha256": sha,
            "label": label,
            "package_name": inv_row.get("package_name") or man_row.get("package_name", ""),
            "cert_sha256": inv_row.get("cert_sha256", ""),
            "abis": inv_row.get("abis", ""),
            "static_status": static_status,
            "dynamic_status": dynamic_status,
            "error_reason": " | ".join(reasons),
        }
        for col in static_feature_cols:
            merged[col] = st_row.get(col, "")
        for col in (*LOGCAT_FEATURE_KEYS, *STRACE_FEATURE_KEYS, *RUNTIME_FEATURE_KEYS):
            merged[col] = dyn_row.get(col, "")

        if static_status == "SUCCESS" and dynamic_status == "SUCCESS":
            hybrid_rows.append(merged)
        else:
            failed_or_partial_rows.append(merged)

    args.dynamic_csv.parent.mkdir(parents=True, exist_ok=True)
    with args.dynamic_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=dynamic_fields)
        w.writeheader()
        w.writerows(dynamic_rows)

    with args.hybrid_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=hybrid_fields)
        w.writeheader()
        w.writerows(hybrid_rows)

    with args.failed_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=hybrid_fields)
        w.writeheader()
        w.writerows(failed_or_partial_rows)

    args.schema_json.parent.mkdir(parents=True, exist_ok=True)
    schema = {
        "official_classes": OFFICIAL_CLASSES,
        "feature_columns": all_feature_cols,
        "feature_groups": {
            "static": static_feature_cols,
            "logcat": LOGCAT_FEATURE_KEYS,
            "strace": STRACE_FEATURE_KEYS,
            "runtime": RUNTIME_FEATURE_KEYS,
        },
    }
    args.schema_json.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    print(f"Saved dynamic_features.csv : {args.dynamic_csv} ({len(dynamic_rows)} rows)")
    print(f"Saved hybrid_dataset.csv   : {args.hybrid_csv} ({len(hybrid_rows)} clean SUCCESS rows)")
    print(f"Saved failed_or_partial.csv: {args.failed_csv} ({len(failed_or_partial_rows)} rows)")
    print(f"Saved feature_schema.json  : {args.schema_json} ({len(all_feature_cols)} features)")

    print("\nClean Hybrid Rows per Class:")
    counts = Counter(r["label"] for r in hybrid_rows)
    for cls in OFFICIAL_CLASSES:
        print(f"  {cls:<10}: {counts.get(cls, 0)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
