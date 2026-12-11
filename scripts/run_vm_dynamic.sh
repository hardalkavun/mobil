#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="/home/hardalkavun/mobil-proje"
VM_NAME="redroid-sandbox"
VM_USER="eren"
VM_IP=""
MODE=""
WORKERS=4
DURATION=180
TARGET_PER_CLASS=""
PULL_ONLY=0

usage() {
  cat <<EOF
Usage: $(basename "$0") (--pilot | --full | --pull-only) [options]

Modes:
  --pilot               Run 10-APK pilot using data/pilot_inventory.csv (target 2/class)
  --full                Run full dataset using data/inventory.csv (default target 100/class)
  --pull-only           Only pull dynamic_logs, dynamic_runs.db, and manifest back from VM

Options:
  --vm-ip IP            VM IP address (default: auto-detect via virsh, fallback 192.168.120.20)
  --vm-user USER        VM SSH username (default: eren)
  --workers N           Parallel Redroid containers inside VM (default: 4)
  --duration SEC        Dynamic observation seconds per APK (default: 180)
  --target-per-class N  Override SUCCESS target per class
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pilot) MODE="pilot"; shift ;;
    --full) MODE="full"; shift ;;
    --pull-only) PULL_ONLY=1; shift ;;
    --vm-ip) VM_IP="$2"; shift 2 ;;
    --vm-user) VM_USER="$2"; shift 2 ;;
    --workers) WORKERS="$2"; shift 2 ;;
    --duration) DURATION="$2"; shift 2 ;;
    --target-per-class) TARGET_PER_CLASS="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "$PULL_ONLY" -eq 0 && -z "$MODE" ]]; then
  echo "[ERROR] Specify --pilot, --full, or --pull-only." >&2
  usage
  exit 1
fi

if [[ -z "$VM_IP" ]]; then
  VM_IP=$(sudo virsh domifaddr "$VM_NAME" 2>/dev/null | grep -oE '192\.168\.[0-9]+\.[0-9]+' | head -n 1 || true)
  if [[ -z "$VM_IP" ]]; then
    VM_IP="192.168.120.20"
  fi
fi

echo "[INFO] Target VM: ${VM_USER}@${VM_IP}"

if ! ssh -o ConnectTimeout=5 "${VM_USER}@${VM_IP}" "echo SSH_OK >/dev/null"; then
  echo "[ERROR] Cannot reach ${VM_USER}@${VM_IP} via SSH." >&2
  echo "Start the VM first: sudo virsh start ${VM_NAME}" >&2
  exit 1
fi

pull_results() {
  echo "[INFO] Pulling dynamic logs and run state back to ${PROJECT_ROOT}/data/..."
  mkdir -p "${PROJECT_ROOT}/data/dynamic_logs"
  if command -v rsync >/dev/null 2>&1 && ssh "${VM_USER}@${VM_IP}" "command -v rsync >/dev/null 2>&1"; then
    rsync -av "${VM_USER}@${VM_IP}:~/sandbox_work/dynamic_logs/" "${PROJECT_ROOT}/data/dynamic_logs/"
    rsync -av "${VM_USER}@${VM_IP}:~/sandbox_work/dynamic_run_manifest.csv" "${PROJECT_ROOT}/data/" || true
    rsync -av "${VM_USER}@${VM_IP}:~/sandbox_work/dynamic_runs.db" "${PROJECT_ROOT}/data/" || true
  else
    scp -r "${VM_USER}@${VM_IP}:~/sandbox_work/dynamic_logs/." "${PROJECT_ROOT}/data/dynamic_logs/" || true
    scp "${VM_USER}@${VM_IP}:~/sandbox_work/dynamic_run_manifest.csv" "${PROJECT_ROOT}/data/" || true
    scp "${VM_USER}@${VM_IP}:~/sandbox_work/dynamic_runs.db" "${PROJECT_ROOT}/data/" || true
  fi
  echo "[OK] Results synced to ${PROJECT_ROOT}/data/"
}

if [[ "$PULL_ONLY" -eq 1 ]]; then
  pull_results
  exit 0
fi

# Verify binder_linux and docker inside VM
if ! ssh "${VM_USER}@${VM_IP}" "grep -q binder /proc/filesystems && docker info >/dev/null 2>&1"; then
  echo "[ERROR] VM is missing binder_linux or Docker access." >&2
  echo "Inside VM check: sudo modprobe binder_linux devices=\"binder,hwbinder,vndbinder\" && groups" >&2
  exit 1
fi

if [[ "$MODE" == "pilot" ]]; then
  INV_CSV="${PROJECT_ROOT}/data/pilot_inventory.csv"
  TARGET_PER_CLASS="${TARGET_PER_CLASS:-2}"
else
  INV_CSV="${PROJECT_ROOT}/data/inventory.csv"
  TARGET_PER_CLASS="${TARGET_PER_CLASS:-100}"
fi

if [[ ! -f "$INV_CSV" ]]; then
  echo "[ERROR] Inventory CSV not found: $INV_CSV" >&2
  exit 1
fi

FILES_LIST=$(mktemp)
trap 'rm -f "$FILES_LIST"' EXIT

python3 - "$INV_CSV" "$FILES_LIST" <<'PY'
import csv, sys
inv_csv, out_list = sys.argv[1], sys.argv[2]
paths = []
with open(inv_csv, "r", newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        if row.get("is_valid") == "True" and row.get("is_duplicate_sha256") != "True" and row.get("has_label_conflict") != "True":
            paths.append(row["file_path"])
with open(out_list, "w", encoding="utf-8") as out:
    out.write("\n".join(paths) + "\n")
print(f"[INFO] Prepared {len(paths)} APK paths for transfer.")
PY

ssh "${VM_USER}@${VM_IP}" "mkdir -p ~/sandbox_work/dynamic_logs"
scp "${PROJECT_ROOT}/scripts/03_dynamic_runner.py" "${VM_USER}@${VM_IP}:~/sandbox_work/03_dynamic_runner.py"
scp "$INV_CSV" "${VM_USER}@${VM_IP}:~/sandbox_work/inventory.csv"

echo "[INFO] Syncing APKs to VM..."
if command -v rsync >/dev/null 2>&1 && ssh "${VM_USER}@${VM_IP}" "command -v rsync >/dev/null 2>&1"; then
  rsync -av --files-from="$FILES_LIST" "${PROJECT_ROOT}/" "${VM_USER}@${VM_IP}:~/sandbox_work/"
else
  tar -C "${PROJECT_ROOT}" -T "$FILES_LIST" -cf - | ssh "${VM_USER}@${VM_IP}" "tar -C ~/sandbox_work -xf -"
fi

echo "[INFO] Starting 03_dynamic_runner.py inside isolated VM (mode=${MODE}, workers=${WORKERS}, duration=${DURATION}s, target=${TARGET_PER_CLASS}/class)..."
ssh "${VM_USER}@${VM_IP}" "python3 ~/sandbox_work/03_dynamic_runner.py \
  --inventory-csv ~/sandbox_work/inventory.csv \
  --apks-root ~/sandbox_work \
  --logs-dir ~/sandbox_work/dynamic_logs \
  --state-db ~/sandbox_work/dynamic_runs.db \
  --manifest-csv ~/sandbox_work/dynamic_run_manifest.csv \
  --workers ${WORKERS} \
  --duration ${DURATION} \
  --target-per-class ${TARGET_PER_CLASS}"

pull_results
