#!/usr/bin/env python3
"""Generate human-readable static + dynamic security findings for analyzed APKs."""

from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import re
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path("/home/hardalkavun/mobil-proje")
OFFICIAL_CLASSES = ["Benign", "Adware", "Banking", "SMS", "Riskware"]

NOTABLE_PERMISSIONS = [
    "SEND_SMS",
    "RECEIVE_SMS",
    "READ_SMS",
    "WRITE_SMS",
    "RECEIVE_MMS",
    "RECEIVE_WAP_PUSH",
    "SYSTEM_ALERT_WINDOW",
    "BIND_ACCESSIBILITY_SERVICE",
    "BIND_DEVICE_ADMIN",
    "REQUEST_INSTALL_PACKAGES",
    "QUERY_ALL_PACKAGES",
    "READ_CONTACTS",
    "WRITE_CONTACTS",
    "READ_CALL_LOG",
    "PROCESS_OUTGOING_CALLS",
    "CALL_PHONE",
    "READ_PHONE_STATE",
    "RECORD_AUDIO",
    "CAMERA",
    "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION",
    "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE",
    "RECEIVE_BOOT_COMPLETED",
    "GET_TASKS",
    "PACKAGE_USAGE_STATS",
    "KILL_BACKGROUND_PROCESSES",
]

URL_RE = re.compile(r"https?://[^\s'\"<>\\]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")

BOILERPLATE_URL_DOMAINS = (
    "schemas.android.com",
    "www.w3.org",
    "w3.org/",
    "apache.org/",
    "purl.org/",
    "ns.adobe.com",
    "xml.org/",
    "xmlpull.org",
    "javax.xml",
    "localhost",
    "127.0.0.1",
    "example.com",
    "example.org",
)
IGNORED_IPS = {"127.0.0.1", "::1", "0.0.0.0", "::", "255.255.255.255", ""}

STRACE_CONNECT_RE = re.compile(r"connect\([^,]+,\s*\{([^}]+)\}")
IPV4_OPT_RE = re.compile(r'inet_addr\("([^"]+)"\)')
IPV6_OPT_RE = re.compile(r'inet_pton\(AF_INET6,\s*"([^"]+)"')
PORT_RE = re.compile(r"htons\((\d+)\)")
EXECVE_RE = re.compile(r"execve(?:at)?\(([^)]+)\)")
OPENAT_RE = re.compile(r'openat\([^,]+,\s*"([^"]+)"')

LOGCAT_INTEREST_RE = re.compile(
    r"(fatal exception|securityexception|smsmanager|\bsms\b|telephony|adview|app_sdk|gms\.ads|"
    r"interstitial|http://|https://|unknownhost|socket|connect|dexclassloader|accessibility|"
    r"system_alert_window|overlay|supersu|magisk|/system/bin/su)",
    re.IGNORECASE,
)
LOGCAT_PREFIX_RE = re.compile(r"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+\d+\s+\d+\s+[VDIWEF]\s+")

SENSITIVE_PATH_TOKENS = (
    "/sdcard",
    "/storage",
    "/data/data",
    "/data/user",
    "databases/",
    "shared_prefs/",
    "/proc/cpuinfo",
    "/system/bin/su",
    "/system/xbin/su",
    "contacts",
    "telephony",
    "mmssms",
    "accounts",
)


def suppress_androguard_logs() -> None:
    for name in ("androguard", "androguard.core", "androguard.core.apk", "androguard.core.dex"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    try:
        from loguru import logger as loguru_logger  # type: ignore

        loguru_logger.disable("androguard")
    except Exception:
        pass


def inspect_static_evidence(apk_path: Path | None, row_meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Extract concrete human-readable static indicators (permissions, manifest flags, URLs, IPs)."""
    dangerous_perms: list[str] = []
    manifest_flags: list[str] = []
    urls: list[str] = []
    ips: list[str] = []

    if row_meta:
        for perm in NOTABLE_PERMISSIONS:
            val = row_meta.get(f"static_perm_{perm}")
            if str(val) in ("1", "1.0", "True", "true"):
                dangerous_perms.append(perm)
        if str(row_meta.get("static_num_boot_receivers", "0")) not in ("", "0", "0.0"):
            manifest_flags.append(f"BOOT_RECEIVER ({row_meta['static_num_boot_receivers']})")
        if str(row_meta.get("static_num_sms_receivers", "0")) not in ("", "0", "0.0"):
            manifest_flags.append(f"SMS_RECEIVER ({row_meta['static_num_sms_receivers']})")
        if str(row_meta.get("static_has_accessibility_service", "0")) in ("1", "1.0"):
            manifest_flags.append("ACCESSIBILITY_SERVICE")
        if str(row_meta.get("static_has_device_admin", "0")) in ("1", "1.0"):
            manifest_flags.append("DEVICE_ADMIN")

    if apk_path is not None and apk_path.is_file():
        suppress_androguard_logs()
        try:
            from androguard.core.apk import APK  # type: ignore
            from androguard.core.dex import DEX  # type: ignore

            apk = APK(str(apk_path))
            if not dangerous_perms:
                short_perms = {p.rsplit(".", 1)[-1] for p in (apk.get_permissions() or []) if p}
                dangerous_perms = [p for p in NOTABLE_PERMISSIONS if p in short_perms]

            seen_urls: set[str] = set()
            seen_ips: set[str] = set()
            for dex_bytes in apk.get_all_dex():
                dex_obj = DEX(dex_bytes)
                for raw_s in dex_obj.get_strings():
                    s = raw_s.decode("utf-8", errors="ignore") if isinstance(raw_s, (bytes, bytearray)) else str(raw_s)
                    if not s or len(s) > 1024:
                        continue
                    lower_s = s.lower()
                    if "http://" in lower_s or "https://" in lower_s:
                        for u in URL_RE.findall(s):
                            u_clean = u.rstrip(").,;\"'")
                            u_low = u_clean.lower()
                            if any(b in u_low for b in BOILERPLATE_URL_DOMAINS):
                                continue
                            if len(u_clean) < 12:
                                continue
                            if u_clean not in seen_urls:
                                seen_urls.add(u_clean)
                                urls.append(u_clean)
                    if "." in s:
                        for ip in IPV4_RE.findall(s):
                            if ip not in IGNORED_IPS and not ip.startswith(("0.", "127.", "10.0.2.")) and ip not in seen_ips:
                                seen_ips.add(ip)
                                ips.append(ip)
        except Exception:
            pass

    return {
        "dangerous_permissions": dangerous_perms,
        "manifest_flags": manifest_flags,
        "embedded_urls": urls[:8],
        "embedded_ips": ips[:6],
    }


def inspect_dynamic_evidence(logcat_path: Path | None, strace_path: Path | None) -> dict[str, Any]:
    """Extract concrete network endpoints, executed commands, sensitive files, and notable logcat lines."""
    connect_counter: Counter[str] = Counter()
    exec_commands: list[str] = []
    seen_exec: set[str] = set()
    sensitive_files: list[str] = []
    seen_files: set[str] = set()
    notable_logcat: list[str] = []
    seen_lc: set[str] = set()

    if strace_path is not None and strace_path.is_file():
        lines = strace_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        for line in lines:
            if "Operation not permitted" in line:
                continue

            if "connect(" in line and ("AF_INET" in line):
                m_conn = STRACE_CONNECT_RE.search(line)
                sockaddr = m_conn.group(1) if m_conn else line
                ip_val = ""
                m4 = IPV4_OPT_RE.search(sockaddr)
                m6 = IPV6_OPT_RE.search(sockaddr)
                if m4:
                    ip_val = m4.group(1).strip()
                elif m6:
                    ip_val = m6.group(1).strip()
                    if ip_val.startswith("::ffff:"):
                        ip_val = ip_val[len("::ffff:") :]
                if ip_val and ip_val not in IGNORED_IPS:
                    m_port = PORT_RE.search(sockaddr)
                    port = m_port.group(1) if m_port else "?"
                    connect_counter[f"{ip_val}:{port}"] += 1

            if "execve" in line:
                m_ex = EXECVE_RE.search(line)
                if m_ex:
                    cmd_str = re.sub(r",\s*0x[0-9a-fA-F]+.*$", "", m_ex.group(1)).strip()
                    cmd_str = cmd_str[:140]
                    if cmd_str and cmd_str not in seen_exec:
                        seen_exec.add(cmd_str)
                        exec_commands.append(cmd_str)

            if "openat(" in line:
                m_op = OPENAT_RE.search(line)
                if m_op:
                    fpath = m_op.group(1)
                    lower_fp = fpath.lower()
                    if any(tok in lower_fp for tok in SENSITIVE_PATH_TOKENS):
                        if fpath not in seen_files:
                            seen_files.add(fpath)
                            sensitive_files.append(fpath)

    if logcat_path is not None and logcat_path.is_file():
        for line in logcat_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if LOGCAT_INTEREST_RE.search(line):
                norm = LOGCAT_PREFIX_RE.sub("", line).strip()
                if norm and norm not in seen_lc:
                    seen_lc.add(norm)
                    notable_logcat.append(line.strip()[:180])
                if len(notable_logcat) >= 8:
                    break

    return {
        "network_endpoints": [
            {"endpoint": ep, "count": cnt}
            for ep, cnt in connect_counter.most_common(10)
        ],
        "executed_commands": exec_commands[:8],
        "sensitive_files": sensitive_files[:8],
        "notable_logcat": notable_logcat[:5],
    }


def extract_apk_evidence(
    apk_path: Path | None,
    logcat_path: Path | None,
    strace_path: Path | None,
    row_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Combine human-readable static and dynamic security evidence for one APK."""
    static_ev = inspect_static_evidence(apk_path, row_meta=row_meta)
    dynamic_ev = inspect_dynamic_evidence(logcat_path, strace_path)
    score = (
        len(dynamic_ev["network_endpoints"]) * 12
        + len(dynamic_ev["executed_commands"]) * 10
        + len(dynamic_ev["sensitive_files"]) * 4
        + len(dynamic_ev["notable_logcat"]) * 3
        + len(static_ev["dangerous_permissions"])
    )
    return {
        "static": static_ev,
        "dynamic": dynamic_ev,
        "activity_score": score,
    }


def _worker_extract(task: tuple[dict[str, str], str, str]) -> dict[str, Any]:
    row_meta, apk_str, logs_str = task
    sha = row_meta["sha256"]
    apk_path = Path(apk_str) if apk_str else None
    logs_dir = Path(logs_str)
    ev = extract_apk_evidence(
        apk_path=apk_path,
        logcat_path=logs_dir / f"{sha}_logcat.txt",
        strace_path=logs_dir / f"{sha}_strace.log",
        row_meta=row_meta,
    )
    return {
        "sha256": sha,
        "label": row_meta["label"],
        "package_name": row_meta.get("package_name", ""),
        "abis": row_meta.get("abis", ""),
        "monkey_events": row_meta.get("dyn_run_monkey_events", ""),
        "logcat_lines": row_meta.get("dyn_lc_total_lines", ""),
        "strace_lines": row_meta.get("dyn_st_total_syscalls", ""),
        **ev,
    }


def render_markdown(findings: list[dict[str, Any]]) -> str:
    lines: list[str] = [
        "# APK Statik ve Dinamik Güvenlik Bulguları Raporu",
        "",
        f"Toplam temiz (`SUCCESS`) analiz edilen APK sayısı: **{len(findings)}**",
        "",
        "## 1. Sınıf Bazlı Özet",
        "",
        "| Sınıf | APK | Dış Ağ Bağlantısı Yapan | Komut (`execve`) Çalıştıran | Hassas Dosya Erişimi Olan | Gömülü URL İçeren |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]

    by_class: dict[str, list[dict[str, Any]]] = {c: [] for c in OFFICIAL_CLASSES}
    for item in findings:
        by_class.setdefault(item["label"], []).append(item)

    for cls in OFFICIAL_CLASSES:
        items = by_class.get(cls, [])
        net_cnt = sum(1 for x in items if x["dynamic"]["network_endpoints"])
        exec_cnt = sum(1 for x in items if x["dynamic"]["executed_commands"])
        file_cnt = sum(1 for x in items if x["dynamic"]["sensitive_files"])
        url_cnt = sum(1 for x in items if x["static"]["embedded_urls"])
        lines.append(f"| {cls} | {len(items)} | {net_cnt} | {exec_cnt} | {file_cnt} | {url_cnt} |")

    lines.extend(["", "## 2. Sınıflara Göre Öne Çıkan Somut Zararlı / Uygulama Aktiviteleri", ""])

    for cls in OFFICIAL_CLASSES:
        items = sorted(by_class.get(cls, []), key=lambda x: x["activity_score"], reverse=True)
        lines.append(f"### {cls} (En Aktif İlk {min(5, len(items))} Örnek)")
        lines.append("")
        for item in items[:5]:
            st = item["static"]
            dy = item["dynamic"]
            lines.append(f"#### `{item['package_name']}` (`{item['sha256'][:12]}` | ABI: `{item['abis']}`)")
            lines.append(
                f"- **Koşum:** Monkey `{item['monkey_events']}` | Logcat `{item['logcat_lines']}` satır | "
                f"Strace `{item['strace_lines']}` sistem çağrısı"
            )
            perms = ", ".join(st["dangerous_permissions"][:10]) or "Yok / minimal"
            lines.append(f"- **Statik İzinler:** {perms}")
            if st["manifest_flags"]:
                lines.append(f"- **Manifest Bileşenleri:** {', '.join(st['manifest_flags'])}")
            if st["embedded_urls"]:
                lines.append(f"- **Kodda Gömülü URL'ler:** `{'` | `'.join(st['embedded_urls'][:4])}`")
            if st["embedded_ips"]:
                lines.append(f"- **Kodda Gömülü IP'ler:** `{'`, `'.join(st['embedded_ips'][:4])}`")
            if dy["network_endpoints"]:
                eps = ", ".join(f"`{e['endpoint']}` ({e['count']}x)" for e in dy["network_endpoints"][:5])
                lines.append(f"- **Dinamik Ağ Girişimleri (`connect`):** {eps}")
            if dy["executed_commands"]:
                cmds = "; ".join(f"`{c}`" for c in dy["executed_commands"][:4])
                lines.append(f"- **Çalıştırılan Komutlar (`execve`):** {cmds}")
            if dy["sensitive_files"]:
                fps = ", ".join(f"`{p}`" for p in dy["sensitive_files"][:5])
                lines.append(f"- **Hassas Dosya Erişimleri (`openat`):** {fps}")
            if dy["notable_logcat"]:
                lines.append("- **Dikkat Çeken `logcat` Kayıtları:**")
                for lc in dy["notable_logcat"][:3]:
                    lines.append(f"  - `{lc}`")
            lines.append("")

    lines.extend(
        [
            "## 3. Tüm İncelenen APK'ların Özet Tablosu",
            "",
            "| Sınıf | SHA-256 (İlk 12) | Paket Adı | Ağ (`connect`) | Komut (`execve`) | İzin Sayısı | Gömülü URL |",
            "| :--- | :--- | :--- | :--- | :--- | :---: | :---: |",
        ]
    )
    for item in findings:
        eps = ", ".join(e["endpoint"] for e in item["dynamic"]["network_endpoints"][:2]) or "-"
        cmds = str(len(item["dynamic"]["executed_commands"]))
        perms = str(len(item["static"]["dangerous_permissions"]))
        urls = item["static"]["embedded_urls"][0][:45] if item["static"]["embedded_urls"] else "-"
        lines.append(
            f"| {item['label']} | `{item['sha256'][:12]}` | `{item['package_name']}` | {eps} | {cmds} | {perms} | {urls} |"
        )

    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate human-readable static + dynamic APK security report.")
    parser.add_argument("--hybrid-csv", type=Path, default=PROJECT_ROOT / "data" / "hybrid_dataset.csv")
    parser.add_argument("--inventory-csv", type=Path, default=PROJECT_ROOT / "data" / "inventory.csv")
    parser.add_argument("--logs-dir", type=Path, default=PROJECT_ROOT / "data" / "dynamic_logs")
    parser.add_argument("--out-json", type=Path, default=PROJECT_ROOT / "results" / "apk_security_findings.json")
    parser.add_argument("--out-md", type=Path, default=PROJECT_ROOT / "results" / "apk_security_findings.md")
    parser.add_argument("--workers", type=int, default=max(1, min(8, os.cpu_count() or 4)))
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not args.hybrid_csv.is_file() or not args.inventory_csv.is_file():
        print("[ERROR] hybrid_dataset.csv or inventory.csv not found.", file=sys.stderr)
        return 1

    inv_paths: dict[str, str] = {}
    with args.inventory_csv.open("r", newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            p = Path(r["file_path"])
            inv_paths[r["sha256"]] = str(p if p.is_absolute() else PROJECT_ROOT / p)

    tasks: list[tuple[dict[str, str], str, str]] = []
    with args.hybrid_csv.open("r", newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            tasks.append((r, inv_paths.get(r["sha256"], ""), str(args.logs_dir)))

    print(f"Extracting human-readable static + dynamic evidence for {len(tasks)} APKs...")
    findings: list[dict[str, Any]] = []
    with ProcessPoolExecutor(max_workers=args.workers) as ex:
        futures = [ex.submit(_worker_extract, t) for t in tasks]
        for fut in as_completed(futures):
            findings.append(fut.result())

    findings.sort(key=lambda x: (OFFICIAL_CLASSES.index(x["label"]), -x["activity_score"], x["sha256"]))

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(findings, indent=2, ensure_ascii=False), encoding="utf-8")
    args.out_md.write_text(render_markdown(findings), encoding="utf-8")

    print(f"Saved JSON report: {args.out_json}")
    print(f"Saved Markdown report: {args.out_md}")
    print("\n=== Top 2 Standout APKs per Class ===")
    for cls in OFFICIAL_CLASSES:
        cls_items = [x for x in findings if x["label"] == cls][:2]
        for x in cls_items:
            eps = [f"{e['endpoint']}({e['count']}x)" for e in x["dynamic"]["network_endpoints"][:3]]
            cmds = x["dynamic"]["executed_commands"][:2]
            urls = x["static"]["embedded_urls"][:2]
            perms = x["static"]["dangerous_permissions"][:5]
            print(
                f"[{cls:<8}] {x['sha256'][:12]} | {x['package_name']} | perms={perms} | "
                f"urls={urls} | net={eps} | exec={cmds}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
