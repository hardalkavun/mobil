#!/usr/bin/env python3
"""Validate extracted APKs and build the master SHA-256, ABI, SDK, and certificate inventory."""

from __future__ import annotations

import argparse
import csv
import hashlib
import logging
import os
import sys
import zipfile
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Any

OFFICIAL_CLASSES = ("Benign", "Adware", "Banking", "SMS", "Riskware")
PROJECT_ROOT = Path("/home/hardalkavun/mobil-proje")
X86_ABIS = {"x86", "x86_64"}
ARM_BRIDGE_ABIS = {"x86", "x86_64", "armeabi-v7a", "arm64-v8a", "armeabi"}

INVENTORY_FIELDS = [
    "sha256",
    "label",
    "file_path",
    "file_size_bytes",
    "is_valid",
    "error_reason",
    "package_name",
    "version_name",
    "version_code",
    "min_sdk",
    "target_sdk",
    "cert_sha256",
    "abis",
    "abi_compat_x86_only",
    "abi_compat_arm_bridge",
    "main_activity",
    "has_launcher_activity",
    "has_classes_dex",
    "is_duplicate_sha256",
    "has_label_conflict",
]


def compute_sha256(path: Path) -> str:
    """Compute hex SHA-256 digest for a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_abis_from_zip(zf: zipfile.ZipFile) -> list[str]:
    """Detect native ABIs present under lib/<abi>/*.so inside an APK."""
    abis: set[str] = set()
    for name in zf.namelist():
        if name.startswith("lib/") and name.endswith(".so"):
            parts = name.split("/")
            if len(parts) >= 3 and parts[1]:
                abis.add(parts[1])
    return sorted(abis)


def extract_cert_sha256(apk_obj: Any) -> str | None:
    """Return SHA-256 of the first signing certificate (v3 -> v2 -> v1)."""
    getters = (
        "get_certificates_der_v3",
        "get_certificates_der_v2",
        "get_certificates_der_v1",
    )
    for getter_name in getters:
        getter = getattr(apk_obj, getter_name, None)
        if getter is None:
            continue
        try:
            certs = getter()
            if certs:
                first = certs[0]
                if isinstance(first, (bytes, bytearray)) and len(first) > 0:
                    return hashlib.sha256(first).hexdigest()
        except Exception:
            continue
    return None


def suppress_androguard_logs() -> None:
    """Silence verbose Androguard / loguru logging inside worker processes."""
    for logger_name in ("androguard", "androguard.core", "androguard.core.apk", "androguard.core.axml"):
        logging.getLogger(logger_name).setLevel(logging.CRITICAL)
    try:
        from loguru import logger as loguru_logger  # type: ignore

        loguru_logger.disable("androguard")
    except Exception:
        pass


def inspect_single_apk(task: tuple[str, str]) -> dict[str, Any]:
    """Inspect one APK file and return its structured inventory record."""
    label, apk_str = task
    apk_path = Path(apk_str)

    try:
        rel_path = str(apk_path.relative_to(PROJECT_ROOT))
    except ValueError:
        rel_path = str(apk_path)

    row: dict[str, Any] = {
        "sha256": "",
        "label": label,
        "file_path": rel_path,
        "file_size_bytes": 0,
        "is_valid": False,
        "error_reason": "",
        "package_name": "",
        "version_name": "",
        "version_code": "",
        "min_sdk": "",
        "target_sdk": "",
        "cert_sha256": "",
        "abis": "",
        "abi_compat_x86_only": False,
        "abi_compat_arm_bridge": False,
        "main_activity": "",
        "has_launcher_activity": False,
        "has_classes_dex": False,
        "is_duplicate_sha256": False,
        "has_label_conflict": False,
    }

    try:
        row["file_size_bytes"] = apk_path.stat().st_size
        row["sha256"] = compute_sha256(apk_path)
    except OSError as exc:
        row["error_reason"] = f"io_error: {exc}"
        return row

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = set(zf.namelist())
            if "AndroidManifest.xml" not in names:
                row["error_reason"] = "missing_AndroidManifest.xml"
                return row
            has_dex = any(n.startswith("classes") and n.endswith(".dex") for n in names)
            row["has_classes_dex"] = has_dex
            detected_abis = extract_abis_from_zip(zf)
    except (zipfile.BadZipFile, OSError) as exc:
        row["error_reason"] = f"bad_zip: {exc}"
        return row

    if detected_abis:
        abi_set = set(detected_abis)
        row["abis"] = "|".join(detected_abis)
        row["abi_compat_x86_only"] = bool(abi_set & X86_ABIS)
        row["abi_compat_arm_bridge"] = bool(abi_set & ARM_BRIDGE_ABIS)
    else:
        row["abis"] = "pure-java"
        row["abi_compat_x86_only"] = True
        row["abi_compat_arm_bridge"] = True

    suppress_androguard_logs()
    try:
        from androguard.core.apk import APK  # type: ignore
    except ImportError:
        try:
            from androguard.core.bytecodes.apk import APK  # type: ignore
        except ImportError as exc:
            row["error_reason"] = f"androguard_import_error: {exc}"
            return row

    try:
        apk = APK(str(apk_path))
        pkg = apk.get_package() or ""
        if not pkg:
            row["error_reason"] = "empty_package_name"
            return row
        row["package_name"] = pkg
        row["version_name"] = apk.get_androidversion_name() or ""
        row["version_code"] = apk.get_androidversion_code() or ""
        row["min_sdk"] = apk.get_min_sdk_version() or ""
        row["target_sdk"] = apk.get_target_sdk_version() or ""
        row["cert_sha256"] = extract_cert_sha256(apk) or ""

        main_act = apk.get_main_activity() or ""
        row["main_activity"] = main_act
        row["has_launcher_activity"] = bool(main_act)
        row["is_valid"] = bool(row["has_classes_dex"])
        if not row["has_classes_dex"]:
            row["error_reason"] = "missing_classes_dex"
    except Exception as exc:
        row["error_reason"] = f"androguard_parse_error: {type(exc).__name__}: {exc}"
        return row

    return row


def check_androguard_available() -> bool:
    """Verify androguard is importable before spawning worker pool."""
    try:
        import androguard  # noqa: F401
        return True
    except ImportError:
        return False


def parse_args() -> argparse.Namespace:
    default_workers = max(1, min(8, os.cpu_count() or 4))
    parser = argparse.ArgumentParser(
        description="Validate APKs and generate data/inventory.csv with SHA-256, SDK, ABI, and certificate metadata."
    )
    parser.add_argument(
        "--raw-dir",
        type=Path,
        default=PROJECT_ROOT / "data" / "raw_apks",
        help="Directory containing class subfolders of extracted APKs.",
    )
    parser.add_argument(
        "--output-csv",
        type=Path,
        default=PROJECT_ROOT / "data" / "inventory.csv",
        help="Output CSV path (default: /home/hardalkavun/mobil-proje/data/inventory.csv).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=default_workers,
        help=f"Number of parallel worker processes (default: {default_workers}).",
    )
    return parser.parse_args()


def print_summary(rows: list[dict[str, Any]]) -> None:
    """Print per-class validation and ABI compatibility summary table."""
    header = (
        f"{'Class':<10} {'Total':>6} {'Valid':>6} {'UniqSHA':>8} "
        f"{'PureJava':>9} {'x86Ready':>9} {'ARMBridge':>10} {'Launcher':>9} {'Invalid':>8}"
    )
    print("\n" + header)
    print("-" * len(header))

    for cls in OFFICIAL_CLASSES:
        cls_rows = [r for r in rows if r["label"] == cls]
        total = len(cls_rows)
        valid_rows = [r for r in cls_rows if r["is_valid"]]
        uniq_sha = len({r["sha256"] for r in valid_rows if r["sha256"]})
        pure_java = sum(1 for r in valid_rows if r["abis"] == "pure-java")
        x86_ready = sum(1 for r in valid_rows if r["abi_compat_x86_only"])
        arm_ready = sum(1 for r in valid_rows if r["abi_compat_arm_bridge"])
        launcher = sum(1 for r in valid_rows if r["has_launcher_activity"])
        invalid = total - len(valid_rows)
        print(
            f"{cls:<10} {total:>6} {len(valid_rows):>6} {uniq_sha:>8} "
            f"{pure_java:>9} {x86_ready:>9} {arm_ready:>10} {launcher:>9} {invalid:>8}"
        )

    print("-" * len(header))
    total_all = len(rows)
    valid_all = [r for r in rows if r["is_valid"]]
    dups = sum(1 for r in rows if r["is_duplicate_sha256"])
    conflicts = sum(1 for r in rows if r["has_label_conflict"])
    print(f"Total scanned: {total_all} | Valid: {len(valid_all)} | Duplicate SHA256: {dups} | Label conflicts: {conflicts}")


def main() -> int:
    args = parse_args()

    if not check_androguard_available():
        print(
            "[ERROR] 'androguard' is not installed in the current Python environment.\n"
            "Activate your project virtual environment first:\n"
            "  source /home/hardalkavun/mobil-proje/.venv/bin/activate",
            file=sys.stderr,
        )
        return 1

    raw_dir: Path = args.raw_dir
    if not raw_dir.is_dir():
        print(f"[ERROR] Raw APK directory does not exist: {raw_dir}", file=sys.stderr)
        return 1

    tasks: list[tuple[str, str]] = []
    for cls in OFFICIAL_CLASSES:
        cls_dir = raw_dir / cls
        if not cls_dir.is_dir():
            continue
        for apk_path in sorted(cls_dir.glob("*.apk")):
            tasks.append((cls, str(apk_path)))

    if not tasks:
        print(f"[WARN] No .apk files found under {raw_dir}")
        return 0

    print(f"Inspecting {len(tasks)} APKs using {args.workers} workers...")
    rows: list[dict[str, Any]] = []
    with ProcessPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(inspect_single_apk, t): t for t in tasks}
        for i, future in enumerate(as_completed(futures), start=1):
            rows.append(future.result())
            if i % 100 == 0 or i == len(tasks):
                print(f"  Processed {i}/{len(tasks)} APKs...")

    # Deterministic order for CSV and duplicate detection
    rows.sort(key=lambda r: (OFFICIAL_CLASSES.index(r["label"]), r["file_path"]))

    sha_labels: dict[str, set[str]] = {}
    for r in rows:
        sha = r["sha256"]
        if sha:
            sha_labels.setdefault(sha, set()).add(r["label"])

    seen_sha: set[str] = set()
    for r in rows:
        sha = r["sha256"]
        if not sha:
            continue
        if sha in seen_sha:
            r["is_duplicate_sha256"] = True
        else:
            seen_sha.add(sha)
        if len(sha_labels.get(sha, set())) > 1:
            r["has_label_conflict"] = True

    args.output_csv.parent.mkdir(parents=True, exist_ok=True)
    with args.output_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=INVENTORY_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Saved inventory CSV: {args.output_csv}")
    print_summary(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
