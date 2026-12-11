#!/usr/bin/env python3
"""Organize static, dynamic, and hybrid model outputs into clean, self-contained summary folders."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path("/home/hardalkavun/mobil-proje")
OFFICIAL_CLASSES = ["Benign", "Adware", "Banking", "SMS", "Riskware"]


def copy_if_exists(src: Path, dst: Path) -> None:
    if src.is_file():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def build_static_folder(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    inv_csv = PROJECT_ROOT / "data" / "inventory.csv"
    st_csv = PROJECT_ROOT / "data" / "static_features.csv"

    copy_if_exists(st_csv, out_dir / "static_features.csv")
    copy_if_exists(inv_csv, out_dir / "inventory.csv")

    if not inv_csv.is_file() or not st_csv.is_file():
        return

    inv_df = pd.read_csv(inv_csv)
    st_df = pd.read_csv(st_csv)
    perm_cols = [c for c in st_df.columns if c.startswith("static_perm_")]

    summary_rows = []
    top_perms_lines = []
    for cls in OFFICIAL_CLASSES:
        inv_cls = inv_df[inv_df["label"] == cls]
        st_cls = st_df[(st_df["label"] == cls) & (st_df["static_status"] == "SUCCESS")]

        total_scanned = int(len(inv_cls))
        valid_cnt = int((inv_cls["is_valid"].astype(str) == "True").sum())
        row = {
            "Sinif": cls,
            "Toplam_APK": total_scanned,
            "Gecerli_APK": valid_cnt,
            "Statik_SUCCESS": int(len(st_cls)),
            "Ort_Boyut_KB": round(float(st_cls["static_file_size_kb"].mean()), 1) if not st_cls.empty else 0.0,
            "Ort_Izin_Sayisi": round(float(st_cls["static_num_permissions_total"].mean()), 1) if not st_cls.empty else 0.0,
            "Ort_Tehlikeli_Izin": round(float(st_cls["static_num_dangerous_permissions"].mean()), 2) if not st_cls.empty else 0.0,
            "Ort_Activity": round(float(st_cls["static_num_activities"].mean()), 1) if not st_cls.empty else 0.0,
            "Ort_Service": round(float(st_cls["static_num_services"].mean()), 1) if not st_cls.empty else 0.0,
            "Ort_Receiver": round(float(st_cls["static_num_receivers"].mean()), 1) if not st_cls.empty else 0.0,
            "SEND_SMS_Yuzde": round(float(st_cls["static_perm_SEND_SMS"].mean() * 100), 1) if not st_cls.empty else 0.0,
            "Overlay_Yuzde": round(float(st_cls["static_perm_SYSTEM_ALERT_WINDOW"].mean() * 100), 1) if not st_cls.empty else 0.0,
            "Accessibility_Yuzde": round(float(st_cls["static_perm_BIND_ACCESSIBILITY_SERVICE"].mean() * 100), 1) if not st_cls.empty else 0.0,
            "BootReceiver_Yuzde": round(float(st_cls["static_perm_RECEIVE_BOOT_COMPLETED"].mean() * 100), 1) if not st_cls.empty else 0.0,
            "Ort_DEX_Sinif": round(float(st_cls["static_dex_num_classes"].mean()), 0) if not st_cls.empty else 0.0,
            "Ort_DEX_Metot": round(float(st_cls["static_dex_num_methods"].mean()), 0) if not st_cls.empty else 0.0,
            "Ort_URL_Sayisi": round(float(st_cls["static_str_url_count"].mean()), 1) if not st_cls.empty else 0.0,
        }
        summary_rows.append(row)

        if not st_cls.empty:
            perm_rates = (
                st_cls[perm_cols]
                .mean()
                .sort_values(ascending=False)
                .head(5)
            )
            formatted = ", ".join(
                f"`{k.replace('static_perm_', '')}` (%{v * 100:.0f})"
                for k, v in perm_rates.items()
            )
            top_perms_lines.append(f"- **{cls}:** {formatted}")

    summary_df = pd.DataFrame(summary_rows)
    summary_df.to_csv(out_dir / "statik_ozet_sinif_bazli.csv", index=False)

    # ABI distribution from valid inventory rows
    valid_inv = inv_df[inv_df["is_valid"].astype(str) == "True"]
    pure_java_cnt = int((valid_inv["abis"] == "pure-java").sum())
    x86_cnt = int((valid_inv["abi_compat_x86_only"].astype(str) == "True").sum())
    arm_cnt = int((valid_inv["abi_compat_arm_bridge"].astype(str) == "True").sum())
    launcher_cnt = int((valid_inv["has_launcher_activity"].astype(str) == "True").sum())

    md_lines = [
        "# Statik Analiz Sonuçları Özeti",
        "",
        "Bu klasörde `Androguard 4.1.4` ile APK'lar hiç çalıştırılmadan çıkarılan statik analiz çıktıları yer alır.",
        "",
        "## Dosyalar",
        "- `statik_ozet_sinif_bazli.csv`: 5 sınıf için izin, Manifest bileşeni, DEX ve URL ortalamaları",
        "- `static_features.csv`: Her APK için çıkarılan 76 statik özniteliğin tam tablosu",
        "- `inventory.csv`: Tüm 1.250 APK'nın SHA-256, paket adı, SDK, sertifika ve ABI uyumluluk envanteri",
        "",
        "## Envanter ve ABI Dağılımı",
        f"- Toplam taranan APK: **{len(inv_df)}** | Geçerli APK: **{len(valid_inv)}** | Statik `SUCCESS`: **{int((st_df['static_status'] == 'SUCCESS').sum())}**",
        f"- Pure-Java: **{pure_java_cnt}** | x86 Uyumlu: **{x86_cnt}** | ARM-Bridge (Redroid) Uyumlu: **{arm_cnt}** | Launcher Activity bulunan: **{launcher_cnt}**",
        "",
        "## Sınıflara Göre Statik Karşılaştırma",
        "",
        "| Sınıf | Geçerli APK | Ort. Boyut (KB) | Ort. İzin | Tehlikeli İzin | SEND_SMS (%) | Overlay (%) | Accessibility (%) | Boot (%) | Ort. DEX Sınıf | Ort. URL |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in summary_rows:
        md_lines.append(
            f"| {r['Sinif']} | {r['Gecerli_APK']} | {r['Ort_Boyut_KB']} | {r['Ort_Izin_Sayisi']} | "
            f"{r['Ort_Tehlikeli_Izin']} | %{r['SEND_SMS_Yuzde']} | %{r['Overlay_Yuzde']} | "
            f"%{r['Accessibility_Yuzde']} | %{r['BootReceiver_Yuzde']} | {int(r['Ort_DEX_Sinif'])} | {r['Ort_URL_Sayisi']} |"
        )

    md_lines.extend(["", "## Sınıflara Göre En Sık İstenen İlk 5 İzin", "", *top_perms_lines, ""])
    (out_dir / "STATIK_OZET_RAPOR.md").write_text("\n".join(md_lines), encoding="utf-8")


def build_dynamic_folder(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    man_csv = PROJECT_ROOT / "data" / "dynamic_run_manifest.csv"
    dyn_csv = PROJECT_ROOT / "data" / "dynamic_features.csv"
    fail_csv = PROJECT_ROOT / "data" / "failed_or_partial.csv"
    find_md = PROJECT_ROOT / "results" / "apk_security_findings.md"
    res_json = PROJECT_ROOT / "results" / "resource_usage_summary.json"
    raw_logs_dir = PROJECT_ROOT / "data" / "dynamic_logs"

    copy_if_exists(man_csv, out_dir / "dynamic_run_manifest.csv")
    copy_if_exists(dyn_csv, out_dir / "dynamic_features.csv")
    copy_if_exists(fail_csv, out_dir / "failed_or_partial.csv")
    copy_if_exists(find_md, out_dir / "apk_security_findings.md")
    copy_if_exists(res_json, out_dir / "resource_usage_summary.json")

    symlink_path = out_dir / "ham_loglar"
    if symlink_path.is_symlink() or symlink_path.exists():
        if symlink_path.is_symlink() or symlink_path.is_file():
            symlink_path.unlink()
        elif symlink_path.is_dir():
            shutil.rmtree(symlink_path)
    if raw_logs_dir.is_dir():
        os.symlink(raw_logs_dir, symlink_path)

    if not man_csv.is_file() or not dyn_csv.is_file():
        return

    man_df = pd.read_csv(man_csv)
    dyn_df = pd.read_csv(dyn_csv)
    merged = man_df.merge(
        dyn_df[["sha256", "dyn_st_inet_connect_count", "dyn_st_exec_shell_count", "dyn_st_evasion_probe_count"]],
        on="sha256",
        how="left",
    )

    summary_rows = []
    for cls in OFFICIAL_CLASSES:
        c_all = merged[merged["label"] == cls]
        c_ok = c_all[c_all["status"] == "SUCCESS"]
        net_cnt = int((pd.to_numeric(c_ok["dyn_st_inet_connect_count"], errors="coerce").fillna(0) > 0).sum())
        exec_ev_cnt = int(
            (
                (pd.to_numeric(c_ok["dyn_st_exec_shell_count"], errors="coerce").fillna(0) > 0)
                | (pd.to_numeric(c_ok["dyn_st_evasion_probe_count"], errors="coerce").fillna(0) > 0)
            ).sum()
        )
        summary_rows.append(
            {
                "Sinif": cls,
                "Denenen": int(len(c_all)),
                "SUCCESS": int((c_all["status"] == "SUCCESS").sum()),
                "PARTIAL": int((c_all["status"] == "PARTIAL").sum()),
                "FAILED": int((c_all["status"] == "FAILED").sum()),
                "Ort_Boot_Sn": round(float(c_ok["boot_sec"].mean()), 2) if not c_ok.empty else 0.0,
                "Ort_Monkey_Olay": round(float(c_ok["monkey_events_injected"].mean()), 0) if not c_ok.empty else 0.0,
                "Ort_Logcat_Satir": round(float(c_ok["logcat_lines"].mean()), 1) if not c_ok.empty else 0.0,
                "Ort_Strace_Cagri": round(float(c_ok["strace_lines"].mean()), 0) if not c_ok.empty else 0.0,
                "Ort_CPU_Yuzde": round(float(c_ok["avg_cpu_pct"].mean()), 2) if not c_ok["avg_cpu_pct"].dropna().empty else 0.0,
                "Ort_Max_RAM_MB": round(float(c_ok["max_mem_mb"].mean()), 1) if not c_ok["max_mem_mb"].dropna().empty else 0.0,
                "Dis_Ag_Baglantisi_Yapan": net_cnt,
                "Shell_veya_Evasion_Yapan": exec_ev_cnt,
            }
        )

    pd.DataFrame(summary_rows).to_csv(out_dir / "dinamik_ozet_sinif_bazli.csv", index=False)

    res_info = json.loads(res_json.read_text(encoding="utf-8")) if res_json.is_file() else {}
    total_runs = res_info.get("total_runs", len(man_df))
    status_counts = res_info.get("status_counts", {})

    md_lines = [
        "# Dinamik Analiz Sonuçları Özeti",
        "",
        "Bu klasörde izole KVM Ubuntu Server VM (`192.168.120.20`, dış internet ve LAN kapalı) içindeki temiz Redroid (Android 11) container'larında 180 sn koşulan APK çıktıları yer alır.",
        "",
        "## Dosyalar",
        "- `apk_security_findings.md`: Her APK'nın bağlandığı gerçek IP:Port, çalıştırdığı `execve` komutu, hassas dosya ve `logcat` kanıtları (**insan gözüyle okunabilir ana rapor**)",
        "- `dinamik_ozet_sinif_bazli.csv`: Sınıflara göre başarı, `monkey`, `logcat`, `strace`, CPU/RAM ve ağ/evasion özetleri",
        "- `dynamic_run_manifest.csv`: Çalıştırılan her APK'nın tek tek koşum karnesi (`SUCCESS`/`PARTIAL`/`FAILED`)",
        "- `dynamic_features.csv`: Loglardan çıkarılan 53 sayısal dinamik öznitelik (`FAILED` olanlar `NaN`)",
        "- `failed_or_partial.csv`: Eksik veya başarısız koşumların ayrı tutulduğu tablo",
        "- `ham_loglar/`: Her APK'ya ait ham `<sha256>_logcat.txt` ve `<sha256>_strace.log` dosyalarının bulunduğu klasör kısayolu",
        "",
        "## Koşum ve Kaynak Özeti",
        f"- Toplam denenen APK: **{total_runs}** | Durum dağılımı: `SUCCESS={status_counts.get('SUCCESS', 0)}`, `PARTIAL={status_counts.get('PARTIAL', 0)}`, `FAILED={status_counts.get('FAILED', 0)}`",
        f"- Ortalama Android boot süresi: **{res_info.get('success_avg_boot_sec', '-')} sn** | Ortalama toplam koşum: **{res_info.get('success_avg_wall_sec', '-')} sn**",
        f"- Container kaynak ortalaması: CPU **%{res_info.get('success_avg_cpu_pct', '-')}** | Ortalama tepe RAM: **{res_info.get('success_avg_max_mem_mb', '-')} MB** (en yüksek: **{res_info.get('success_peak_mem_mb', '-')} MB**)",
        "",
        "## Sınıflara Göre Dinamik Karşılaştırma",
        "",
        "| Sınıf | Denenen | SUCCESS | PARTIAL | FAILED | Ort. Monkey | Ort. Logcat | Ort. Strace | Ağ (`connect`) Yapan | Shell/Evasion Yapan |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in summary_rows:
        md_lines.append(
            f"| {r['Sinif']} | {r['Denenen']} | {r['SUCCESS']} | {r['PARTIAL']} | {r['FAILED']} | "
            f"{int(r['Ort_Monkey_Olay'])} | {r['Ort_Logcat_Satir']} | {int(r['Ort_Strace_Cagri'])} | "
            f"{r['Dis_Ag_Baglantisi_Yapan']} | {r['Shell_veya_Evasion_Yapan']} |"
        )
    md_lines.append("")
    (out_dir / "DINAMIK_OZET_RAPOR.md").write_text("\n".join(md_lines), encoding="utf-8")


def build_hybrid_folder(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    copies = [
        (PROJECT_ROOT / "data" / "hybrid_dataset.csv", out_dir / "hybrid_dataset.csv"),
        (PROJECT_ROOT / "models" / "feature_schema.json", out_dir / "feature_schema.json"),
        (PROJECT_ROOT / "results" / "ablation_results.csv", out_dir / "ablation_results.csv"),
        (PROJECT_ROOT / "results" / "ablation_comparison.png", out_dir / "ablation_comparison.png"),
        (PROJECT_ROOT / "results" / "classification_report.txt", out_dir / "classification_report.txt"),
        (PROJECT_ROOT / "results" / "confusion_matrix_rf.png", out_dir / "confusion_matrix_rf.png"),
        (PROJECT_ROOT / "results" / "confusion_matrix_xgb.png", out_dir / "confusion_matrix_xgb.png"),
        (PROJECT_ROOT / "results" / "shap_summary.png", out_dir / "shap_summary.png"),
        (PROJECT_ROOT / "results" / "shap_top_features.csv", out_dir / "shap_top_features.csv"),
    ]
    for src, dst in copies:
        copy_if_exists(src, dst)


def main() -> int:
    static_dir = PROJECT_ROOT / "statik_analiz_sonuclari"
    dynamic_dir = PROJECT_ROOT / "dinamik_analiz_sonuclari"
    hybrid_dir = PROJECT_ROOT / "hibrit_model_sonuclari"

    build_static_folder(static_dir)
    build_dynamic_folder(dynamic_dir)
    build_hybrid_folder(hybrid_dir)

    print(f"[OK] Statik özet klasörü  : {static_dir}")
    print(f"[OK] Dinamik özet klasörü : {dynamic_dir}")
    print(f"[OK] Hibrit model klasörü : {hybrid_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
