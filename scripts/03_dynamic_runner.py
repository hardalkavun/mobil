#!/usr/bin/env python3
"""Parallel, resumable Redroid dynamic analysis runner (stdlib-only for isolated VM execution)."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import queue
import re
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

STRACE_SYSCALLS = (
    "openat,read,write,unlinkat,renameat,fchmodat,"
    "socket,connect,sendto,sendmsg,recvfrom,recvmsg,bind,"
    "execve,execveat,clone,kill,ptrace"
)

MANIFEST_COLUMNS = [
    "sha256",
    "label",
    "apk_path",
    "package_name",
    "status",
    "error_reason",
    "duration_sec",
    "boot_sec",
    "install_ok",
    "launch_ok",
    "app_pid",
    "monkey_events_injected",
    "early_fatal_crash",
    "logcat_lines",
    "strace_lines",
    "avg_cpu_pct",
    "max_mem_mb",
    "total_wall_sec",
    "started_at",
    "finished_at",
]

EVENTS_RE = re.compile(r"Events injected:\s*(\d+)")
MEM_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*([KMG]i?B)", re.IGNORECASE)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_cmd(cmd: list[str], timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    """Execute a subprocess safely with DEVNULL stdin."""
    return subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        timeout=timeout,
    )


def parse_mem_to_mb(mem_str: str) -> float | None:
    """Parse Docker stats memory string (e.g. '691.8MiB / 9.711GiB') to MiB."""
    first_part = mem_str.split("/")[0].strip()
    m = MEM_RE.search(first_part)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit.startswith("k"):
        return val / 1024.0
    if unit.startswith("m"):
        return val
    if unit.startswith("g"):
        return val * 1024.0
    return val


def poll_docker_stats(container_name: str) -> tuple[float | None, float | None]:
    """Collect instantaneous CPU% and memory usage (MiB) via docker stats."""
    try:
        res = run_cmd(
            ["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}|{{.MemUsage}}", container_name],
            timeout=10.0,
        )
        if res.returncode != 0 or "|" not in res.stdout:
            return None, None
        cpu_raw, mem_raw = res.stdout.strip().splitlines()[0].split("|", 1)
        cpu_val = float(cpu_raw.strip().rstrip("%"))
        mem_val = parse_mem_to_mb(mem_raw)
        return cpu_val, mem_val
    except Exception:
        return None, None


def cleanup_slot(container_name: str, serial: str) -> None:
    """Ensure container and ADB connection for a worker slot are completely removed."""
    try:
        run_cmd(["adb", "disconnect", serial], timeout=8.0)
    except Exception:
        pass
    try:
        run_cmd(["docker", "rm", "-f", container_name], timeout=15.0)
    except Exception:
        pass


def start_redroid_container(container_name: str, port: int, image: str, boot_timeout: int = 90) -> float:
    """Start a clean headless Redroid container and wait until Android boot completes."""
    serial = f"127.0.0.1:{port}"
    cleanup_slot(container_name, serial)

    t0 = time.monotonic()
    res = run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--privileged",
            "--name",
            container_name,
            "-p",
            f"127.0.0.1:{port}:5555",
            image,
            "androidboot.redroid_gpu_mode=guest",
        ],
        timeout=30.0,
    )
    if res.returncode != 0:
        raise RuntimeError(f"docker_run_failed: {res.stderr.strip() or res.stdout.strip()}")

    deadline = time.monotonic() + boot_timeout
    while time.monotonic() < deadline:
        try:
            run_cmd(["adb", "connect", serial], timeout=8.0)
            boot = run_cmd(["adb", "-s", serial, "shell", "getprop", "sys.boot_completed"], timeout=6.0)
            if boot.returncode == 0 and boot.stdout.strip() == "1":
                return round(time.monotonic() - t0, 2)
        except Exception:
            pass
        time.sleep(2.0)

    raise TimeoutError(f"redroid_boot_timeout_after_{boot_timeout}s")


def resolve_app_pid(serial: str, package_name: str) -> int | None:
    """Resolve running PID for target package inside Redroid."""
    for _ in range(4):
        try:
            res = run_cmd(["adb", "-s", serial, "shell", "pidof", package_name], timeout=6.0)
            tokens = [t for t in res.stdout.strip().split() if t.isdigit()]
            if tokens:
                return int(tokens[0])

            ps_res = run_cmd(["adb", "-s", serial, "shell", "ps", "-A", "-o", "PID,NAME"], timeout=6.0)
            for line in ps_res.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0].isdigit() and parts[1].startswith(package_name):
                    return int(parts[0])
        except Exception:
            pass
        time.sleep(2.0)
    return None


def stream_to_file_worker(
    proc: subprocess.Popen[bytes],
    out_path: Path,
    max_bytes: int,
    stop_event: threading.Event,
) -> None:
    """Stream subprocess stdout to a file up to max_bytes without blocking pipes."""
    written = 0
    truncated = False
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("wb") as f:
        assert proc.stdout is not None
        while not stop_event.is_set():
            chunk = proc.stdout.read(8192)
            if not chunk:
                break
            if not truncated:
                if written + len(chunk) <= max_bytes:
                    f.write(chunk)
                    written += len(chunk)
                else:
                    remaining = max(0, max_bytes - written)
                    if remaining > 0:
                        f.write(chunk[:remaining])
                    f.write(b"\n[TRUNCATED_AT_MAX_LOG_MB]\n")
                    truncated = True
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    break


def count_lines(path: Path) -> int:
    if not path.is_file():
        return 0
    with path.open("rb") as f:
        return sum(1 for _ in f)


def check_fatal_exception(logcat_path: Path) -> bool:
    if not logcat_path.is_file():
        return False
    try:
        text = logcat_path.read_text(encoding="utf-8", errors="ignore")
        return "FATAL EXCEPTION" in text
    except OSError:
        return False


def analyze_single_apk(
    *,
    sha256: str,
    label: str,
    apk_path: Path,
    package_name: str,
    main_activity: str,
    logs_dir: Path,
    slot_id: int,
    port: int,
    image: str,
    duration_sec: int,
    max_log_mb: int,
) -> dict[str, Any]:
    """Run one isolated 180s dynamic analysis lifecycle for a single APK."""
    container_name = f"redroid-slot-{slot_id}"
    serial = f"127.0.0.1:{port}"
    logcat_path = logs_dir / f"{sha256}_logcat.txt"
    strace_path = logs_dir / f"{sha256}_strace.log"
    max_bytes = max_log_mb * 1024 * 1024

    started_at = utc_now_iso()
    t_wall_start = time.monotonic()

    record: dict[str, Any] = {
        "sha256": sha256,
        "label": label,
        "apk_path": str(apk_path),
        "package_name": package_name,
        "status": "FAILED",
        "error_reason": "",
        "duration_sec": 0.0,
        "boot_sec": 0.0,
        "install_ok": 0,
        "launch_ok": 0,
        "app_pid": "",
        "monkey_events_injected": 0,
        "early_fatal_crash": 0,
        "logcat_lines": 0,
        "strace_lines": 0,
        "avg_cpu_pct": "",
        "max_mem_mb": "",
        "total_wall_sec": 0.0,
        "started_at": started_at,
        "finished_at": "",
    }

    logcat_proc: subprocess.Popen[bytes] | None = None
    strace_proc: subprocess.Popen[bytes] | None = None
    stop_event = threading.Event()
    reader_threads: list[threading.Thread] = []

    try:
        if not apk_path.is_file():
            record["error_reason"] = f"apk_not_found: {apk_path}"
            return record

        record["boot_sec"] = start_redroid_container(container_name, port, image)

        # FR-03 / UAT-02: Clear logcat buffer before APK installation
        run_cmd(["adb", "-s", serial, "logcat", "-c"], timeout=10.0)

        # Install APK with runtime permissions granted
        inst = run_cmd(["adb", "-s", serial, "install", "-r", "-g", str(apk_path)], timeout=90.0)
        if inst.returncode != 0 or "Success" not in (inst.stdout + inst.stderr):
            msg = (inst.stderr or inst.stdout).strip().splitlines()[-1:] or ["install_failed"]
            record["error_reason"] = f"install_failed: {msg[0]}"
            return record
        record["install_ok"] = 1

        # Launch APK
        launch = run_cmd(
            [
                "adb",
                "-s",
                serial,
                "shell",
                "monkey",
                "-p",
                package_name,
                "-c",
                "android.intent.category.LAUNCHER",
                "--pct-syskeys",
                "0",
                "1",
            ],
            timeout=20.0,
        )
        if launch.returncode != 0 and main_activity:
            comp = main_activity if "/" in main_activity else f"{package_name}/{main_activity}"
            launch = run_cmd(["adb", "-s", serial, "shell", "am", "start", "-n", comp], timeout=20.0)

        time.sleep(3.0)
        pid = resolve_app_pid(serial, package_name)
        if pid is None:
            record["error_reason"] = "launch_no_pid"
            return record

        record["launch_ok"] = 1
        record["app_pid"] = pid

        # Start PID-filtered logcat and strace capture
        logcat_proc = subprocess.Popen(
            ["adb", "-s", serial, "logcat", f"--pid={pid}", "-v", "threadtime"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        strace_proc = subprocess.Popen(
            [
                "docker",
                "exec",
                container_name,
                "/system/bin/strace",
                "-f",
                "-tt",
                "-e",
                f"trace={STRACE_SYSCALLS}",
                "-p",
                str(pid),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

        for proc, path in ((logcat_proc, logcat_path), (strace_proc, strace_path)):
            t = threading.Thread(target=stream_to_file_worker, args=(proc, path, max_bytes, stop_event), daemon=True)
            t.start()
            reader_threads.append(t)

        # Observation loop (default 180s per Req #8)
        t_obs_start = time.monotonic()
        last_stats_poll = -999.0
        checked_early_crash = False
        cpu_samples: list[float] = []
        mem_samples: list[float] = []

        while True:
            elapsed = time.monotonic() - t_obs_start
            if elapsed >= duration_sec:
                break

            if not checked_early_crash and elapsed >= 10.0:
                checked_early_crash = True
                if check_fatal_exception(logcat_path) and resolve_app_pid(serial, package_name) is None:
                    record["early_fatal_crash"] = 1

            if elapsed - last_stats_poll >= 15.0:
                last_stats_poll = elapsed
                cpu_val, mem_val = poll_docker_stats(container_name)
                if cpu_val is not None:
                    cpu_samples.append(cpu_val)
                if mem_val is not None:
                    mem_samples.append(mem_val)

            try:
                mk = run_cmd(
                    [
                        "adb",
                        "-s",
                        serial,
                        "shell",
                        "monkey",
                        "-p",
                        package_name,
                        "--pct-syskeys",
                        "0",
                        "--throttle",
                        "300",
                        "--ignore-crashes",
                        "--ignore-timeouts",
                        "--ignore-security-exceptions",
                        "-v",
                        "50",
                    ],
                    timeout=25.0,
                )
                m = EVENTS_RE.search(mk.stdout + "\n" + mk.stderr)
                if m:
                    record["monkey_events_injected"] += int(m.group(1))
            except Exception:
                pass

            remaining = duration_sec - (time.monotonic() - t_obs_start)
            if remaining > 0:
                time.sleep(min(3.0, remaining))

        record["duration_sec"] = round(time.monotonic() - t_obs_start, 2)
        if cpu_samples:
            record["avg_cpu_pct"] = round(sum(cpu_samples) / len(cpu_samples), 2)
        if mem_samples:
            record["max_mem_mb"] = round(max(mem_samples), 2)

    except Exception as exc:
        record["error_reason"] = f"runner_exception: {type(exc).__name__}: {exc}"
    finally:
        stop_event.set()
        for proc in (logcat_proc, strace_proc):
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3.0)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
        for t in reader_threads:
            t.join(timeout=2.0)

        cleanup_slot(container_name, serial)

        record["logcat_lines"] = count_lines(logcat_path)
        record["strace_lines"] = count_lines(strace_path)
        record["total_wall_sec"] = round(time.monotonic() - t_wall_start, 2)
        record["finished_at"] = utc_now_iso()

        # Classify run completeness cleanly (Req #3, #7, #12)
        if not record["error_reason"]:
            if record["logcat_lines"] == 0 and record["strace_lines"] == 0:
                record["status"] = "FAILED"
                record["error_reason"] = "zero_logcat_and_strace_lines"
            elif record["early_fatal_crash"] == 1:
                record["status"] = "PARTIAL"
                record["error_reason"] = "early_fatal_exception_within_10s"
            elif record["logcat_lines"] == 0 or record["strace_lines"] <= 1:
                record["status"] = "PARTIAL"
                record["error_reason"] = "missing_logcat_or_strace_stream"
            elif record["monkey_events_injected"] == 0:
                record["status"] = "PARTIAL"
                record["error_reason"] = "zero_monkey_events_injected"
            else:
                record["status"] = "SUCCESS"

    return record


def init_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS dynamic_runs (
            sha256 TEXT PRIMARY KEY,
            label TEXT,
            apk_path TEXT,
            package_name TEXT,
            status TEXT,
            error_reason TEXT,
            duration_sec REAL,
            boot_sec REAL,
            install_ok INTEGER,
            launch_ok INTEGER,
            app_pid TEXT,
            monkey_events_injected INTEGER,
            early_fatal_crash INTEGER,
            logcat_lines INTEGER,
            strace_lines INTEGER,
            avg_cpu_pct REAL,
            max_mem_mb REAL,
            total_wall_sec REAL,
            started_at TEXT,
            finished_at TEXT
        )
        """
    )
    conn.commit()
    return conn


def upsert_record(conn: sqlite3.Connection, rec: dict[str, Any]) -> None:
    placeholders = ", ".join(["?"] * len(MANIFEST_COLUMNS))
    cols = ", ".join(MANIFEST_COLUMNS)
    updates = ", ".join(f"{c}=excluded.{c}" for c in MANIFEST_COLUMNS if c != "sha256")
    sql = (
        f"INSERT INTO dynamic_runs ({cols}) VALUES ({placeholders}) "
        f"ON CONFLICT(sha256) DO UPDATE SET {updates}"
    )
    conn.execute(sql, [rec.get(c, "") for c in MANIFEST_COLUMNS])
    conn.commit()


def export_manifest(conn: sqlite3.Connection, manifest_csv: Path) -> None:
    manifest_csv.parent.mkdir(parents=True, exist_ok=True)
    cur = conn.execute(f"SELECT {', '.join(MANIFEST_COLUMNS)} FROM dynamic_runs ORDER BY label, sha256")
    rows = cur.fetchall()
    with manifest_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(MANIFEST_COLUMNS)
        writer.writerows(rows)


def resolve_apk_path(apks_root: Path, inv_row: dict[str, str]) -> Path:
    raw = Path(inv_row["file_path"])
    candidates = [
        apks_root / raw,
        apks_root / inv_row["label"] / raw.name,
        raw,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return candidates[0]


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run isolated parallel Redroid dynamic analysis with ADB monkey, PID logcat, strace, and docker stats."
    )
    parser.add_argument(
        "--inventory-csv",
        type=Path,
        default=Path("/home/hardalkavun/mobil-proje/data/inventory.csv"),
        help="Path to inventory.csv.",
    )
    parser.add_argument(
        "--apks-root",
        type=Path,
        default=Path("/home/hardalkavun/mobil-proje"),
        help="Base directory containing APK files (or data/raw_apks/...).",
    )
    parser.add_argument(
        "--logs-dir",
        type=Path,
        default=Path("/home/hardalkavun/mobil-proje/data/dynamic_logs"),
        help="Directory to write <sha256>_logcat.txt and <sha256>_strace.log.",
    )
    parser.add_argument(
        "--state-db",
        type=Path,
        default=Path("/home/hardalkavun/mobil-proje/data/dynamic_runs.db"),
        help="SQLite state DB for crash-safe resumption.",
    )
    parser.add_argument(
        "--manifest-csv",
        type=Path,
        default=Path("/home/hardalkavun/mobil-proje/data/dynamic_run_manifest.csv"),
        help="Exported CSV of dynamic run metadata and resource usage.",
    )
    parser.add_argument("--workers", type=int, default=4, help="Parallel Redroid containers (default: 4, max rec: 6).")
    parser.add_argument("--duration", type=int, default=180, help="Observation duration per APK in seconds (default: 180).")
    parser.add_argument(
        "--target-per-class",
        type=int,
        default=200,
        help="Stop scheduling a class once this many SUCCESS runs exist (default: 200).",
    )
    parser.add_argument("--base-port", type=int, default=5555, help="Starting localhost ADB port (default: 5555).")
    parser.add_argument("--image", type=str, default="redroid/redroid:11.0.0-latest", help="Redroid Docker image.")
    parser.add_argument("--max-log-mb", type=int, default=25, help="Max MB per logcat/strace file (default: 25).")
    parser.add_argument("--retry-failed", action="store_true", help="Re-run rows previously marked FAILED.")

    # Single-APK mode for live Streamlit invocation
    parser.add_argument("--single-apk", type=Path, default=None, help="Run dynamic analysis for a single APK and print JSON.")
    parser.add_argument("--single-package", type=str, default=None, help="Package name for --single-apk.")
    parser.add_argument("--single-sha256", type=str, default=None, help="Optional SHA-256 for --single-apk.")
    parser.add_argument("--single-main-activity", type=str, default="", help="Optional main activity for --single-apk.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    args.logs_dir.mkdir(parents=True, exist_ok=True)

    # Single-APK live mode
    if args.single_apk is not None:
        if not args.single_apk.is_file():
            print(json.dumps({"status": "FAILED", "error_reason": f"apk_not_found: {args.single_apk}"}))
            return 1
        if not args.single_package:
            print(json.dumps({"status": "FAILED", "error_reason": "--single-package is required with --single-apk"}))
            return 1
        sha = args.single_sha256 or compute_sha256(args.single_apk)
        rec = analyze_single_apk(
            sha256=sha,
            label="Unknown",
            apk_path=args.single_apk,
            package_name=args.single_package,
            main_activity=args.single_main_activity,
            logs_dir=args.logs_dir,
            slot_id=0,
            port=args.base_port,
            image=args.image,
            duration_sec=args.duration,
            max_log_mb=args.max_log_mb,
        )
        print(json.dumps(rec, indent=2))
        return 0

    if not args.inventory_csv.is_file():
        print(f"[ERROR] Inventory CSV not found: {args.inventory_csv}", file=sys.stderr)
        return 1

    conn = init_db(args.state_db)
    db_lock = threading.Lock()

    existing_status: dict[str, str] = {}
    success_counts: dict[str, int] = {}
    for sha, lbl, status in conn.execute("SELECT sha256, label, status FROM dynamic_runs"):
        existing_status[sha] = status
        if status == "SUCCESS":
            success_counts[lbl] = success_counts.get(lbl, 0) + 1

    # Build round-robin balanced work queue across classes
    by_class: dict[str, list[dict[str, Any]]] = {}
    with args.inventory_csv.open("r", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("is_valid") != "True":
                continue
            if row.get("is_duplicate_sha256") == "True" or row.get("has_label_conflict") == "True":
                continue
            if row.get("abi_compat_arm_bridge", "True") != "True":
                continue
            sha = row["sha256"]
            prev = existing_status.get(sha)
            if prev in ("SUCCESS", "PARTIAL"):
                continue
            if prev == "FAILED" and not args.retry_failed:
                continue
            by_class.setdefault(row["label"], []).append(
                {
                    "sha256": sha,
                    "label": row["label"],
                    "apk_path": resolve_apk_path(args.apks_root, row),
                    "package_name": row["package_name"],
                    "main_activity": row.get("main_activity", ""),
                }
            )

    task_q: queue.Queue[dict[str, Any]] = queue.Queue()
    class_names = sorted(by_class.keys())
    max_len = max((len(v) for v in by_class.values()), default=0)
    for i in range(max_len):
        for cls in class_names:
            if i < len(by_class[cls]):
                task_q.put(by_class[cls][i])

    total_queued = task_q.qsize()
    if total_queued == 0:
        print("No pending APKs to run. Exporting current manifest...")
        export_manifest(conn, args.manifest_csv)
        conn.close()
        return 0

    print(
        f"Queued {total_queued} APKs | workers={args.workers} | duration={args.duration}s | "
        f"target_per_class={args.target_per_class} | existing_success={success_counts}"
    )

    completed_counter = {"count": 0}

    def worker_loop(slot_id: int) -> None:
        port = args.base_port + slot_id
        if slot_id > 0:
            time.sleep(slot_id * 2.5)
        while True:
            try:
                item = task_q.get_nowait()
            except queue.Empty:
                return

            lbl = item["label"]
            with db_lock:
                if success_counts.get(lbl, 0) >= args.target_per_class:
                    task_q.task_done()
                    continue

            print(f"[Slot {slot_id} | {lbl}] Starting {item['sha256'][:12]} ({item['package_name']})...")
            rec = analyze_single_apk(
                sha256=item["sha256"],
                label=lbl,
                apk_path=item["apk_path"],
                package_name=item["package_name"],
                main_activity=item["main_activity"],
                logs_dir=args.logs_dir,
                slot_id=slot_id,
                port=port,
                image=args.image,
                duration_sec=args.duration,
                max_log_mb=args.max_log_mb,
            )

            with db_lock:
                upsert_record(conn, rec)
                if rec["status"] == "SUCCESS":
                    success_counts[lbl] = success_counts.get(lbl, 0) + 1
                completed_counter["count"] += 1
                if completed_counter["count"] % 5 == 0:
                    export_manifest(conn, args.manifest_csv)
                print(
                    f"[Slot {slot_id} | {lbl}] Done {item['sha256'][:12]} -> {rec['status']} "
                    f"(logcat={rec['logcat_lines']}, strace={rec['strace_lines']}, "
                    f"monkey={rec['monkey_events_injected']}, wall={rec['total_wall_sec']}s) "
                    f"| class_success={success_counts.get(lbl, 0)}/{args.target_per_class}"
                )
            task_q.task_done()

    threads = [threading.Thread(target=worker_loop, args=(slot_id,), daemon=True) for slot_id in range(args.workers)]
    for t in threads:
        t.start()
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        print("\n[INTERRUPT] Stopping cleanly and saving manifest (resume anytime)...", file=sys.stderr)

    with db_lock:
        export_manifest(conn, args.manifest_csv)
        conn.close()

    print(f"Manifest exported: {args.manifest_csv}")
    print(f"Final SUCCESS counts per class: {success_counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
