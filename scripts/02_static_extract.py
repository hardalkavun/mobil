#!/usr/bin/env python3
"""Parallel Androguard static feature extraction for CICMalDroid 2020 APKs."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import os
import re
import sys
import zipfile
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path("/home/hardalkavun/mobil-proje")

KEY_PERMISSIONS = [
    "SEND_SMS",
    "RECEIVE_SMS",
    "READ_SMS",
    "WRITE_SMS",
    "RECEIVE_MMS",
    "RECEIVE_WAP_PUSH",
    "SYSTEM_ALERT_WINDOW",
    "BIND_ACCESSIBILITY_SERVICE",
    "BIND_DEVICE_ADMIN",
    "GET_TASKS",
    "PACKAGE_USAGE_STATS",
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
    "INTERNET",
    "ACCESS_NETWORK_STATE",
    "ACCESS_WIFI_STATE",
    "RECEIVE_BOOT_COMPLETED",
    "WAKE_LOCK",
    "FOREGROUND_SERVICE",
    "KILL_BACKGROUND_PROCESSES",
]

DANGEROUS_PERMISSIONS = {
    "SEND_SMS",
    "RECEIVE_SMS",
    "READ_SMS",
    "WRITE_SMS",
    "RECEIVE_MMS",
    "RECEIVE_WAP_PUSH",
    "READ_CONTACTS",
    "WRITE_CONTACTS",
    "GET_ACCOUNTS",
    "READ_CALL_LOG",
    "WRITE_CALL_LOG",
    "PROCESS_OUTGOING_CALLS",
    "CALL_PHONE",
    "READ_PHONE_STATE",
    "READ_PHONE_NUMBERS",
    "ANSWER_PHONE_CALLS",
    "RECORD_AUDIO",
    "CAMERA",
    "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION",
    "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE",
    "READ_CALENDAR",
    "WRITE_CALENDAR",
    "BODY_SENSORS",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
}

API_PATTERNS: dict[str, tuple[str, ...]] = {
    "static_api_sms_manager": ("SmsManager", "sendTextMessage", "sendMultipartTextMessage", "sendDataMessage"),
    "static_api_telephony": ("TelephonyManager", "getDeviceId", "getSubscriberId", "getLine1Number", "getSimSerialNumber"),
    "static_api_dex_class_loader": ("DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader", "BaseDexClassLoader"),
    "static_api_runtime_exec": ("Ljava/lang/Runtime;->exec", "ProcessBuilder"),
    "static_api_reflection": ("Ljava/lang/reflect/Method;", "getDeclaredMethod", "getMethod", "Class;->forName"),
    "static_api_crypto": ("Ljavax/crypto/Cipher;", "SecretKeySpec", "MessageDigest", "IvParameterSpec"),
    "static_api_network": ("HttpURLConnection", "OkHttpClient", "Ljava/net/Socket;", "SSLSocket", "WebView"),
    "static_api_accessibility": ("AccessibilityService", "AccessibilityNodeInfo", "performGlobalAction"),
    "static_api_overlay": ("TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT", "WindowManager$LayoutParams"),
    "static_api_location": ("LocationManager", "getLastKnownLocation", "requestLocationUpdates", "FusedLocationProvider"),
    "static_api_contacts_calllog": ("ContactsContract", "CallLog$Calls", "ContentResolver;->query"),
    "static_api_ad_sdk": ("com/google/android/gms/ads", "com/facebook/ads", "com/unity3d/ads", "com/applovin", "AdView", "InterstitialAd"),
    "static_api_package_manager": ("getInstalledPackages", "getInstalledApplications", "PackageInstaller", "setComponentEnabledSetting"),
}

DEX_FEATURE_KEYS = [
    "static_dex_num_classes",
    "static_dex_num_methods",
    "static_dex_num_strings",
    *API_PATTERNS.keys(),
    "static_str_url_count",
    "static_str_http_cleartext_count",
    "static_str_ip_count",
    "static_str_su_root_count",
    "static_str_emulator_check_count",
    "static_str_base64_long_count",
    "static_str_apk_dex_ref_count",
    "static_str_bank_keyword_count",
]

MANIFEST_FEATURE_KEYS = [
    "static_file_size_kb",
    "static_min_sdk",
    "static_target_sdk",
    "static_dex_count",
    "static_native_lib_count",
    "static_has_native_code",
    "static_asset_count",
    "static_res_count",
    "static_num_activities",
    "static_num_services",
    "static_num_receivers",
    "static_num_providers",
    "static_num_intent_filters",
    "static_num_boot_receivers",
    "static_num_sms_receivers",
    "static_has_accessibility_service",
    "static_has_device_admin",
    "static_num_permissions_total",
    "static_num_dangerous_permissions",
    "static_num_custom_permissions",
    *[f"static_perm_{p}" for p in KEY_PERMISSIONS],
]

ALL_FIELDS = [
    "sha256",
    "label",
    "static_status",
    "static_error_reason",
    *MANIFEST_FEATURE_KEYS,
    *DEX_FEATURE_KEYS,
]

URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
BASE64_LONG_RE = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")
SU_ROOT_KEYWORDS = ("/system/bin/su", "/system/xbin/su", "eu.chainfire.supersu", "com.topjohnwu.magisk", "test-keys")
EMU_KEYWORDS = ("goldfish", "ranchu", "generic_x86", "sdk_gphone", "vbox86", "qemu_pipe", "ro.kernel.qemu")
BANK_KEYWORDS = ("iban", "cvv", "pin_code", "cardnumber", "banka", "banking", "otp", "swift", "kredi", "password")


def suppress_androguard_logs() -> None:
    """Silence verbose Androguard / loguru logging inside worker processes."""
    for name in ("androguard", "androguard.core", "androguard.core.apk", "androguard.core.dex", "androguard.core.axml"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    try:
        from loguru import logger as loguru_logger  # type: ignore

        loguru_logger.disable("androguard")
    except Exception:
        pass


def compute_sha256(path: Path) -> str:
    """Compute hex SHA-256 digest for a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_optional_int(value: Any) -> int | str:
    """Parse an integer SDK value; return empty string (NaN in pandas) if unavailable."""
    if value is None or value == "":
        return ""
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return ""


def empty_feature_row(sha256: str, label: str) -> dict[str, Any]:
    """Initialize a static feature row with empty strings (NaN) for unmeasured fields."""
    row: dict[str, Any] = {field: "" for field in ALL_FIELDS}
    row["sha256"] = sha256
    row["label"] = label
    row["static_status"] = "FAILED"
    return row


def inspect_manifest_xml(apk_obj: Any) -> dict[str, int]:
    """Extract intent-filter, boot/SMS receiver, accessibility, and device-admin flags from Manifest XML."""
    counts = {
        "static_num_intent_filters": 0,
        "static_num_boot_receivers": 0,
        "static_num_sms_receivers": 0,
        "static_has_accessibility_service": 0,
        "static_has_device_admin": 0,
    }
    try:
        xml_root = apk_obj.get_android_manifest_xml()
    except Exception:
        return counts
    if xml_root is None:
        return counts

    android_ns = "{http://schemas.android.com/apk/res/android}"
    counts["static_num_intent_filters"] = len(xml_root.findall(".//intent-filter"))

    for receiver in xml_root.findall(".//receiver"):
        perm = receiver.get(f"{android_ns}permission", "")
        if "BIND_DEVICE_ADMIN" in perm:
            counts["static_has_device_admin"] = 1
        actions = [a.get(f"{android_ns}name", "") for a in receiver.findall(".//action")]
        if any("BOOT_COMPLETED" in act for act in actions):
            counts["static_num_boot_receivers"] += 1
        if any("SMS_RECEIVED" in act or "WAP_PUSH_RECEIVED" in act for act in actions):
            counts["static_num_sms_receivers"] += 1

    for service in xml_root.findall(".//service"):
        perm = service.get(f"{android_ns}permission", "")
        actions = [a.get(f"{android_ns}name", "") for a in service.findall(".//action")]
        if "BIND_ACCESSIBILITY_SERVICE" in perm or any("AccessibilityService" in act for act in actions):
            counts["static_has_accessibility_service"] = 1

    return counts


def extract_static_features(apk_path: Path, sha256: str | None = None, label: str = "") -> dict[str, Any]:
    """Extract static manifest, permission, DEX API, and string features from a single APK."""
    resolved_sha = sha256 or compute_sha256(apk_path)
    row = empty_feature_row(resolved_sha, label)

    suppress_androguard_logs()
    try:
        from androguard.core.apk import APK  # type: ignore
        from androguard.core.dex import DEX  # type: ignore
    except ImportError as exc:
        row["static_error_reason"] = f"androguard_import_error: {exc}"
        return row

    try:
        size_kb = round(apk_path.stat().st_size / 1024.0, 2)
    except OSError as exc:
        row["static_error_reason"] = f"io_error: {exc}"
        return row

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            zip_names = zf.namelist()
    except (zipfile.BadZipFile, OSError) as exc:
        row["static_error_reason"] = f"bad_zip: {exc}"
        return row

    try:
        apk = APK(str(apk_path))
        pkg = apk.get_package()
        if not pkg:
            row["static_error_reason"] = "empty_package_name"
            return row
    except Exception as exc:
        row["static_error_reason"] = f"apk_parse_error: {type(exc).__name__}: {exc}"
        return row

    # Manifest & Archive Structure Features
    dex_files = [n for n in zip_names if n.startswith("classes") and n.endswith(".dex")]
    native_libs = [n for n in zip_names if n.startswith("lib/") and n.endswith(".so")]
    asset_files = [n for n in zip_names if n.startswith("assets/") and not n.endswith("/")]
    res_files = [n for n in zip_names if n.startswith("res/") and not n.endswith("/")]

    row["static_file_size_kb"] = size_kb
    row["static_min_sdk"] = parse_optional_int(apk.get_min_sdk_version())
    row["static_target_sdk"] = parse_optional_int(apk.get_target_sdk_version())
    row["static_dex_count"] = len(dex_files)
    row["static_native_lib_count"] = len(native_libs)
    row["static_has_native_code"] = int(len(native_libs) > 0)
    row["static_asset_count"] = len(asset_files)
    row["static_res_count"] = len(res_files)

    row["static_num_activities"] = len(apk.get_activities() or [])
    row["static_num_services"] = len(apk.get_services() or [])
    row["static_num_receivers"] = len(apk.get_receivers() or [])
    row["static_num_providers"] = len(apk.get_providers() or [])
    row.update(inspect_manifest_xml(apk))

    raw_perms = apk.get_permissions() or []
    short_perms = {p.rsplit(".", 1)[-1] for p in raw_perms if p}
    custom_perms = [p for p in raw_perms if p and not p.startswith(("android.permission.", "com.android."))]

    row["static_num_permissions_total"] = len(set(raw_perms))
    row["static_num_dangerous_permissions"] = len(short_perms & DANGEROUS_PERMISSIONS)
    row["static_num_custom_permissions"] = len(set(custom_perms))
    for perm in KEY_PERMISSIONS:
        row[f"static_perm_{perm}"] = int(perm in short_perms)

    # DEX & String Features (kept blank/NaN if DEX parsing fails per Req #12)
    try:
        all_dex = list(apk.get_all_dex())
        if not all_dex:
            row["static_status"] = "PARTIAL"
            row["static_error_reason"] = "no_dex_found"
            return row

        num_classes = 0
        num_methods = 0
        num_strings = 0
        api_hits: dict[str, int] = {k: 0 for k in API_PATTERNS}

        url_count = 0
        http_cleartext_count = 0
        ip_count = 0
        su_root_count = 0
        emu_count = 0
        b64_count = 0
        apk_dex_ref_count = 0
        bank_kw_count = 0

        for dex_bytes in all_dex:
            dex_obj = DEX(dex_bytes)
            classes = dex_obj.get_classes()
            methods = dex_obj.get_methods()
            strings = dex_obj.get_strings()

            num_classes += len(classes)
            num_methods += len(methods)
            num_strings += len(strings)

            method_sigs = [
                f"{m.get_class_name()}->{m.get_name()}"
                for m in methods
            ]
            for api_key, needles in API_PATTERNS.items():
                api_hits[api_key] += sum(
                    1 for sig in method_sigs if any(n in sig for n in needles)
                )

            for raw_s in strings:
                s = raw_s.decode("utf-8", errors="ignore") if isinstance(raw_s, (bytes, bytearray)) else str(raw_s)
                if not s or len(s) > 4096:
                    continue
                lower_s = s.lower()

                for api_key, needles in API_PATTERNS.items():
                    if any(n in s for n in needles):
                        api_hits[api_key] += 1

                if "http://" in lower_s or "https://" in lower_s:
                    urls = URL_RE.findall(s)
                    url_count += len(urls)
                    http_cleartext_count += sum(1 for u in urls if u.lower().startswith("http://"))

                if IPV4_RE.search(s):
                    ip_count += 1
                if any(k in lower_s for k in SU_ROOT_KEYWORDS):
                    su_root_count += 1
                if any(k in lower_s for k in EMU_KEYWORDS):
                    emu_count += 1
                if 40 <= len(s) <= 1024 and BASE64_LONG_RE.match(s):
                    b64_count += 1
                if lower_s.endswith((".apk", ".dex", ".jar", ".so")) or ".dex" in lower_s or ".apk" in lower_s:
                    apk_dex_ref_count += 1
                if any(k in lower_s for k in BANK_KEYWORDS):
                    bank_kw_count += 1

        row["static_dex_num_classes"] = num_classes
        row["static_dex_num_methods"] = num_methods
        row["static_dex_num_strings"] = num_strings
        for api_key, val in api_hits.items():
            row[api_key] = val

        row["static_str_url_count"] = url_count
        row["static_str_http_cleartext_count"] = http_cleartext_count
        row["static_str_ip_count"] = ip_count
        row["static_str_su_root_count"] = su_root_count
        row["static_str_emulator_check_count"] = emu_count
        row["static_str_base64_long_count"] = b64_count
        row["static_str_apk_dex_ref_count"] = apk_dex_ref_count
        row["static_str_bank_keyword_count"] = bank_kw_count
        row["static_status"] = "SUCCESS"
        row["static_error_reason"] = ""
    except Exception as exc:
        row["static_status"] = "PARTIAL"
        row["static_error_reason"] = f"dex_parse_error: {type(exc).__name__}: {exc}"

    return row


def _worker_task(task: tuple[str, str, str]) -> dict[str, Any]:
    sha256, label, path_str = task
    return extract_static_features(Path(path_str), sha256=sha256, label=label)


def check_androguard_available() -> bool:
    """Verify androguard is importable before spawning workers."""
    try:
        import androguard  # noqa: F401
        return True
    except ImportError:
        return False


def parse_args() -> argparse.Namespace:
    default_workers = max(1, min(8, os.cpu_count() or 4))
    parser = argparse.ArgumentParser(
        description="Extract static Androguard features into data/static_features.csv."
    )
    parser.add_argument(
        "--inventory-csv",
        type=Path,
        default=PROJECT_ROOT / "data" / "inventory.csv",
        help="Input inventory CSV from 01_inventory_validate.py.",
    )
    parser.add_argument(
        "--output-csv",
        type=Path,
        default=PROJECT_ROOT / "data" / "static_features.csv",
        help="Output static features CSV.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=default_workers,
        help=f"Number of parallel worker processes (default: {default_workers}).",
    )
    parser.add_argument(
        "--apk",
        type=Path,
        default=None,
        help="Optional single APK path to inspect and print JSON to stdout.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    if not check_androguard_available():
        print(
            "[ERROR] 'androguard' is not installed in this Python environment.\n"
            "Activate the project venv first:\n"
            "  source /home/hardalkavun/mobil-proje/.venv/bin/activate",
            file=sys.stderr,
        )
        return 1

    if args.apk is not None:
        if not args.apk.is_file():
            print(f"[ERROR] APK not found: {args.apk}", file=sys.stderr)
            return 1
        result = extract_static_features(args.apk)
        print(json.dumps(result, indent=2))
        return 0

    if not args.inventory_csv.is_file():
        print(f"[ERROR] Inventory CSV not found: {args.inventory_csv}", file=sys.stderr)
        return 1

    tasks: list[tuple[str, str, str]] = []
    with args.inventory_csv.open("r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for inv_row in reader:
            if inv_row.get("is_valid") != "True":
                continue
            if inv_row.get("is_duplicate_sha256") == "True":
                continue
            if inv_row.get("has_label_conflict") == "True":
                continue
            raw_path = Path(inv_row["file_path"])
            apk_path = raw_path if raw_path.is_absolute() else PROJECT_ROOT / raw_path
            tasks.append((inv_row["sha256"], inv_row["label"], str(apk_path)))

    if not tasks:
        print("[WARN] No valid, unique APKs found in inventory CSV.")
        return 0

    print(f"Extracting static features for {len(tasks)} APKs using {args.workers} workers...")
    rows: list[dict[str, Any]] = []
    with ProcessPoolExecutor(max_workers=args.workers) as executor:
        futures = [executor.submit(_worker_task, t) for t in tasks]
        for i, future in enumerate(as_completed(futures), start=1):
            rows.append(future.result())
            if i % 100 == 0 or i == len(tasks):
                print(f"  Processed {i}/{len(tasks)} APKs...")

    rows.sort(key=lambda r: (r["label"], r["sha256"]))
    args.output_csv.parent.mkdir(parents=True, exist_ok=True)
    with args.output_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=ALL_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Saved static features CSV: {args.output_csv}")
    labels = sorted({r["label"] for r in rows})
    print(f"\n{'Class':<10} {'Total':>6} {'SUCCESS':>8} {'PARTIAL':>8} {'FAILED':>8}")
    print("-" * 44)
    for lbl in labels:
        subset = [r for r in rows if r["label"] == lbl]
        ok = sum(1 for r in subset if r["static_status"] == "SUCCESS")
        part = sum(1 for r in subset if r["static_status"] == "PARTIAL")
        fail = sum(1 for r in subset if r["static_status"] == "FAILED")
        print(f"{lbl:<10} {len(subset):>6} {ok:>8} {part:>8} {fail:>8}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
