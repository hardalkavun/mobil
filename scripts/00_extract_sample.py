#!/usr/bin/env python3
"""Extract a deterministic, balanced sample of valid APK files from CICMalDroid 2020 archives."""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import random
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path

OFFICIAL_CLASSES = ("Benign", "Adware", "Banking", "SMS", "Riskware")
APK_MAGIC = b"PK\x03\x04"


def map_archive_to_class(filename: str) -> str | None:
    """Map an archive filename to one of the 5 official CICMalDroid 2020 classes."""
    lower = filename.lower()
    if "copy" in lower:
        return None
    if "adware" in lower:
        return "Adware"
    if "banking" in lower:
        return "Banking"
    if "benign" in lower:
        return "Benign"
    if "riskware" in lower:
        return "Riskware"
    if "sms" in lower:
        return "SMS"
    return None


def resolve_password(archives_dir: Path, cli_password: str | None) -> str | None:
    """Resolve optional archive password from CLI or standard password files."""
    if cli_password is not None:
        return cli_password
    for candidate in ("unzip password", "unzip_password.txt", "password.txt", "password"):
        pw_path = archives_dir / candidate
        if pw_path.is_file():
            text = pw_path.read_text(encoding="utf-8", errors="ignore").strip()
            if text:
                first_line = text.splitlines()[0].strip()
                print(f"[INFO] Loaded archive password from {pw_path.name}")
                return first_line
    return None


def is_valid_apk_bytes(data: bytes) -> bool:
    """Check whether raw bytes form a ZIP containing AndroidManifest.xml."""
    if len(data) < 4 or data[:4] != APK_MAGIC:
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            return "AndroidManifest.xml" in zf.namelist()
    except (zipfile.BadZipFile, OSError, ValueError):
        return False


def existing_sha256s(class_dir: Path) -> set[str]:
    """Collect SHA-256 hashes of already-extracted APKs in a class directory."""
    hashes: set[str] = set()
    if not class_dir.is_dir():
        return hashes
    for apk_path in class_dir.glob("*.apk"):
        stem = apk_path.stem.lower()
        if len(stem) == 64:
            hashes.add(stem)
        else:
            h = hashlib.sha256()
            with apk_path.open("rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            hashes.add(h.hexdigest())
    return hashes


def save_apk_bytes(
    data: bytes,
    class_dir: Path,
    seen_hashes: set[str],
    global_hashes: set[str],
) -> bool:
    """Validate, deduplicate by SHA-256, and write APK bytes to disk."""
    if not is_valid_apk_bytes(data):
        return False
    sha256 = hashlib.sha256(data).hexdigest()
    if sha256 in seen_hashes or sha256 in global_hashes:
        return False
    out_path = class_dir / f"{sha256}.apk"
    out_path.write_bytes(data)
    seen_hashes.add(sha256)
    global_hashes.add(sha256)
    return True


def extract_from_nested_zip(
    zip_bytes: bytes,
    class_dir: Path,
    seen_hashes: set[str],
    global_hashes: set[str],
    limit: int,
    rng: random.Random,
    password: str | None,
) -> int:
    """Handle either an APK directly or a nested ZIP archive containing APKs."""
    if is_valid_apk_bytes(zip_bytes):
        return 1 if save_apk_bytes(zip_bytes, class_dir, seen_hashes, global_hashes) else 0

    added = 0
    pwd_bytes = password.encode("utf-8") if password else None
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = [
                n for n in zf.namelist()
                if not n.endswith("/") and "__MACOSX" not in n and not Path(n).name.startswith("._")
            ]
            rng.shuffle(names)
            for name in names:
                if len(seen_hashes) >= limit:
                    break
                try:
                    entry_bytes = zf.read(name, pwd=pwd_bytes)
                except RuntimeError:
                    # Retry without password if entry wasn't encrypted, or fail cleanly
                    try:
                        entry_bytes = zf.read(name)
                    except Exception:
                        continue
                except Exception:
                    continue
                if save_apk_bytes(entry_bytes, class_dir, seen_hashes, global_hashes):
                    added += 1
    except (zipfile.BadZipFile, OSError, ValueError):
        return 0
    return added


def process_tar_archive(
    archive_path: Path,
    class_dir: Path,
    seen_hashes: set[str],
    global_hashes: set[str],
    per_class: int,
    rng: random.Random,
    password: str | None,
) -> int:
    """Extract deterministic random APKs from a .tar / .tar.gz / .tgz archive sequentially."""
    mode = "r:gz" if archive_path.name.lower().endswith((".tar.gz", ".tgz")) else "r:"
    with tarfile.open(archive_path, mode) as tf:
        member_names = [
            m.name for m in tf.getmembers()
            if m.isfile() and "__MACOSX" not in m.name and not Path(m.name).name.startswith("._")
        ]

    rng.shuffle(member_names)
    added_total = 0
    idx = 0
    total = len(member_names)

    while len(seen_hashes) < per_class and idx < total:
        needed = per_class - len(seen_hashes)
        batch_size = max(needed * 2, min(100, total - idx))
        batch_set = set(member_names[idx : idx + batch_size])
        idx += batch_size

        with tarfile.open(archive_path, mode) as tf:
            for member in tf:
                if len(seen_hashes) >= per_class:
                    break
                if member.name not in batch_set or not member.isfile():
                    continue
                f_obj = tf.extractfile(member)
                if f_obj is None:
                    continue
                try:
                    data = f_obj.read()
                except Exception:
                    continue
                if len(data) < 4 or data[:4] != APK_MAGIC:
                    continue
                added_total += extract_from_nested_zip(
                    data, class_dir, seen_hashes, global_hashes, per_class, rng, password
                )

    return added_total


def process_tar_stream(
    archive_path: Path,
    class_dir: Path,
    seen_hashes: set[str],
    global_hashes: set[str],
    per_class: int,
    rng: random.Random,
    password: str | None,
    sample_prob: float,
) -> int:
    """Stream APKs sequentially from a potentially partial .tar.gz file."""
    added_total = 0
    try:
        with tarfile.open(archive_path, "r|gz") as tf:
            for member in tf:
                if len(seen_hashes) >= per_class:
                    break
                if not member.isfile() or "__MACOSX" in member.name or Path(member.name).name.startswith("._"):
                    continue
                if rng.random() > sample_prob:
                    continue
                f_obj = tf.extractfile(member)
                if f_obj is None:
                    continue
                try:
                    data = f_obj.read()
                except (EOFError, tarfile.ReadError, zlib.error, OSError):
                    break
                if len(data) < 4 or data[:4] != APK_MAGIC:
                    continue
                added_total += extract_from_nested_zip(
                    data, class_dir, seen_hashes, global_hashes, per_class, rng, password
                )
    except (EOFError, tarfile.ReadError, zlib.error, OSError) as exc:
        print(f"[INFO] Reached end of partial stream ({type(exc).__name__}); extracted {added_total} APKs so far.")
    return added_total


def process_zip_archive(
    archive_path: Path,
    class_dir: Path,
    seen_hashes: set[str],
    global_hashes: set[str],
    per_class: int,
    rng: random.Random,
    password: str | None,
) -> int:
    """Extract deterministic random APKs from a .zip archive."""
    added_total = 0
    pwd_bytes = password.encode("utf-8") if password else None
    with zipfile.ZipFile(archive_path, "r") as zf:
        names = [
            n for n in zf.namelist()
            if not n.endswith("/") and "__MACOSX" not in n and not Path(n).name.startswith("._")
        ]
        rng.shuffle(names)
        for name in names:
            if len(seen_hashes) >= per_class:
                break
            try:
                data = zf.read(name, pwd=pwd_bytes)
            except RuntimeError as exc:
                if "password" in str(exc).lower() and not password:
                    print(
                        f"[ERROR] {archive_path.name} is password-protected. Pass --password.",
                        file=sys.stderr,
                    )
                    break
                try:
                    data = zf.read(name)
                except Exception:
                    continue
            except Exception:
                continue

            if len(data) < 4 or data[:4] != APK_MAGIC:
                continue
            added_total += extract_from_nested_zip(
                data, class_dir, seen_hashes, global_hashes, per_class, rng, password
            )
    return added_total


def process_tar_stream(
    archive_path: Path,
    class_dir: Path,
    seen_hashes: set[str],
    global_hashes: set[str],
    per_class: int,
    rng: random.Random,
    password: str | None,
    sample_prob: float,
) -> int:
    """Stream APKs sequentially from a potentially partial .tar.gz file."""
    added_total = 0
    try:
        with tarfile.open(archive_path, "r|gz") as tf:
            for member in tf:
                if len(seen_hashes) >= per_class:
                    break
                if not member.isfile() or "__MACOSX" in member.name or Path(member.name).name.startswith("._"):
                    continue
                if rng.random() > sample_prob:
                    continue
                f_obj = tf.extractfile(member)
                if f_obj is None:
                    continue
                try:
                    data = f_obj.read()
                except (EOFError, tarfile.ReadError, zlib.error, OSError):
                    break
                if len(data) < 4 or data[:4] != APK_MAGIC:
                    continue
                added_total += extract_from_nested_zip(
                    data, class_dir, seen_hashes, global_hashes, per_class, rng, password
                )
    except (EOFError, tarfile.ReadError, zlib.error, OSError) as exc:
        print(f"[INFO] Reached end of partial stream ({type(exc).__name__}); extracted {added_total} APKs so far.")
    return added_total


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Extract a balanced, SHA-256 deduplicated sample of APKs from CICMalDroid 2020 archives."
    )
    parser.add_argument(
        "--archives-dir",
        type=Path,
        default=Path("/home/hardalkavun/mobil-proje/data/archives"),
        help="Directory containing downloaded CICMalDroid 2020 archives.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("/home/hardalkavun/mobil-proje/data/raw_apks"),
        help="Destination directory for class-labeled APK files.",
    )
    parser.add_argument(
        "--per-class",
        type=int,
        default=250,
        help="Target number of candidate APKs to extract per class (default: 250).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for deterministic sampling (default: 42).",
    )
    parser.add_argument(
        "--password",
        type=str,
        default=None,
        help="Optional password for encrypted zip entries.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Clear existing extracted APKs for classes that have an archive present.",
    )
    parser.add_argument(
        "--stream-file",
        type=Path,
        default=None,
        help="Stream APKs directly from a single (possibly partial) .tar.gz file.",
    )
    parser.add_argument(
        "--stream-class",
        type=str,
        choices=OFFICIAL_CLASSES,
        default=None,
        help="Target class label when using --stream-file.",
    )
    parser.add_argument(
        "--stream-prob",
        type=float,
        default=0.3,
        help="Per-member sampling probability in --stream-file mode (default: 0.3).",
    )
    return parser.parse_args()


def print_summary(output_dir: Path) -> None:
    print("-" * 72)
    total_apks = sum(len(list((output_dir / cls).glob("*.apk"))) for cls in OFFICIAL_CLASSES)
    total_bytes = sum(
        p.stat().st_size for cls in OFFICIAL_CLASSES for p in (output_dir / cls).glob("*.apk")
    )
    print(f"Summary: {total_apks} APKs across {len(OFFICIAL_CLASSES)} classes ({total_bytes / (1024 ** 3):.2f} GiB)")
    print("Tip: Once a class archive is sampled and verified, you may delete or move the .tar.gz to save /home space.")


def main() -> int:
    args = parse_args()
    archives_dir: Path = args.archives_dir
    output_dir: Path = args.output_dir

    output_dir.mkdir(parents=True, exist_ok=True)
    for cls in OFFICIAL_CLASSES:
        (output_dir / cls).mkdir(parents=True, exist_ok=True)

    password = resolve_password(archives_dir, args.password) if archives_dir.is_dir() else args.password

    global_hashes: set[str] = set()
    for cls in OFFICIAL_CLASSES:
        global_hashes.update(existing_sha256s(output_dir / cls))

    if args.stream_file is not None:
        if args.stream_class is None:
            print("[ERROR] --stream-class is required when using --stream-file.", file=sys.stderr)
            return 1
        if not args.stream_file.is_file():
            print(f"[ERROR] Stream file does not exist: {args.stream_file}", file=sys.stderr)
            return 1

        cls = args.stream_class
        class_dir = output_dir / cls
        if args.overwrite:
            for old_apk in class_dir.glob("*.apk"):
                global_hashes.discard(old_apk.stem.lower())
                old_apk.unlink()

        seen = existing_sha256s(class_dir)
        if len(seen) >= args.per_class:
            print(f"[{cls:8s}] Already has {len(seen)} APKs (>= {args.per_class}); skipping.")
        else:
            rng = random.Random(args.seed + OFFICIAL_CLASSES.index(cls))
            print(
                f"[{cls:8s}] Streaming from {args.stream_file.name} "
                f"(current={len(seen)}/{args.per_class}, prob={args.stream_prob})..."
            )
            added = process_tar_stream(
                args.stream_file,
                class_dir,
                seen,
                global_hashes,
                args.per_class,
                rng,
                password,
                args.stream_prob,
            )
            print(f"[{cls:8s}] Added {added} new APKs -> Total: {len(seen)}")

        print_summary(output_dir)
        return 0

    if not archives_dir.is_dir():
        print(f"[ERROR] Archives directory does not exist: {archives_dir}", file=sys.stderr)
        return 1

    supported_suffixes = (".tar.gz", ".tgz", ".tar", ".zip")
    archive_files = sorted(
        p for p in archives_dir.iterdir()
        if p.is_file() and p.name.lower().endswith(supported_suffixes)
    )

    class_archives: dict[str, list[Path]] = {cls: [] for cls in OFFICIAL_CLASSES}
    for arch in archive_files:
        cls = map_archive_to_class(arch.name)
        if cls is None:
            print(f"[SKIP] Ignoring archive: {arch.name}")
            continue
        class_archives[cls].append(arch)

    print(f"Sampling target per class: {args.per_class} (seed={args.seed})")
    print("-" * 72)

    for idx, cls in enumerate(OFFICIAL_CLASSES):
        class_dir = output_dir / cls
        archives = class_archives[cls]

        if args.overwrite and archives:
            for old_apk in class_dir.glob("*.apk"):
                global_hashes.discard(old_apk.stem.lower())
                old_apk.unlink()

        seen = existing_sha256s(class_dir)
        if len(seen) >= args.per_class:
            print(f"[{cls:8s}] Already has {len(seen)} APKs (>= {args.per_class}); skipping.")
            continue

        if not archives:
            print(f"[{cls:8s}] Existing: {len(seen)} APKs | No archive found in {archives_dir}")
            continue

        rng = random.Random(args.seed + idx)
        added = 0
        for arch in archives:
            if len(seen) >= args.per_class:
                break
            print(f"[{cls:8s}] Extracting from {arch.name} (current={len(seen)}/{args.per_class})...")
            lower = arch.name.lower()
            if lower.endswith((".tar.gz", ".tgz", ".tar")):
                added += process_tar_archive(
                    arch, class_dir, seen, global_hashes, args.per_class, rng, password
                )
            elif lower.endswith(".zip"):
                added += process_zip_archive(
                    arch, class_dir, seen, global_hashes, args.per_class, rng, password
                )

        print(f"[{cls:8s}] Added {added} new APKs -> Total: {len(seen)}")

    print_summary(output_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
