#!/usr/bin/env python3
"""Train and evaluate Static/Dynamic/Hybrid RF & XGBoost models with group-safe split, ablation, and SHAP."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import joblib
import matplotlib
import numpy as np
import pandas as pd
import seaborn as sns
import shap
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold, StratifiedShuffleSplit
from sklearn.pipeline import Pipeline
from xgboost import XGBClassifier

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

PROJECT_ROOT = Path("/home/hardalkavun/mobil-proje")
OFFICIAL_CLASSES = ["Benign", "Adware", "Banking", "SMS", "Riskware"]


def build_group_keys(df: pd.DataFrame) -> pd.Series:
    """Assign leakage-safe group IDs using cert_sha256 with fallback for shared/unsigned certs."""
    cert_pkg_counts = df.groupby("cert_sha256")["package_name"].nunique().to_dict()
    cert_lbl_counts = df.groupby("cert_sha256")["label"].nunique().to_dict()

    groups: list[str] = []
    for _, row in df.iterrows():
        cert = str(row.get("cert_sha256") or "").strip()
        pkg = str(row.get("package_name") or "").strip()
        sha = str(row.get("sha256") or "").strip()

        if cert and cert != "nan" and cert_pkg_counts.get(cert, 0) <= 20 and cert_lbl_counts.get(cert, 0) <= 1:
            groups.append(f"cert:{cert}")
        elif pkg and pkg != "nan":
            groups.append(f"pkg:{pkg}")
        else:
            groups.append(f"sha:{sha}")
    return pd.Series(groups, index=df.index)


def split_train_test_group_safe(df: pd.DataFrame, seed: int = 42) -> tuple[np.ndarray, np.ndarray, str]:
    """Create an ~80/20 leakage-free group holdout split ensuring all 5 classes appear in both splits."""
    y = df["label"].values
    groups = build_group_keys(df).values

    n_classes = len(set(y))
    min_groups_per_class = df.assign(_g=groups).groupby("label")["_g"].nunique().min()

    if min_groups_per_class >= 2:
        n_splits = min(5, int(min_groups_per_class))
        sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
        best_split: tuple[np.ndarray, np.ndarray] | None = None
        best_diff = 999.0
        for train_idx, test_idx in sgkf.split(df, y, groups):
            if len(set(y[train_idx])) == n_classes and len(set(y[test_idx])) == n_classes:
                ratio = len(test_idx) / len(df)
                diff = abs(ratio - 0.20)
                if diff < best_diff:
                    best_diff = diff
                    best_split = (train_idx, test_idx)
        if best_split is not None:
            tr, te = best_split
            assert set(df.iloc[tr]["sha256"]).isdisjoint(set(df.iloc[te]["sha256"]))
            assert set(groups[tr]).isdisjoint(set(groups[te]))
            return tr, te, f"StratifiedGroupKFold(k={n_splits})"

    print("[WARN] Too few distinct groups per class for StratifiedGroupKFold; falling back to StratifiedShuffleSplit.")
    sss = StratifiedShuffleSplit(n_splits=1, test_size=0.20, random_state=seed)
    tr, te = next(sss.split(df, y))
    assert set(df.iloc[tr]["sha256"]).isdisjoint(set(df.iloc[te]["sha256"]))
    return tr, te, "StratifiedShuffleSplit(test=0.20)"


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, class_names: list[str]) -> dict[str, Any]:
    """Compute multi-class KPIs plus Benign false alarm rate (Benign flagged as malware)."""
    benign_idx = class_names.index("Benign")
    cm = confusion_matrix(y_true, y_pred, labels=list(range(len(class_names))))
    benign_total = int(cm[benign_idx, :].sum())
    benign_fp_as_malware = int(benign_total - cm[benign_idx, benign_idx])
    benign_false_alarm_rate = (benign_fp_as_malware / benign_total) if benign_total > 0 else 0.0

    # Standard one-vs-rest FPR for Benign class: FP_benign / (FP_benign + TN_benign)
    fp_benign_ovr = int(cm[:, benign_idx].sum() - cm[benign_idx, benign_idx])
    non_benign_total = int(cm.sum() - benign_total)
    benign_ovr_fpr = (fp_benign_ovr / non_benign_total) if non_benign_total > 0 else 0.0

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_precision": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "macro_recall": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "benign_false_alarm_rate": round(float(benign_false_alarm_rate), 4),
        "benign_ovr_fpr": round(float(benign_ovr_fpr), 4),
    }


def make_models(seed: int) -> dict[str, Any]:
    rf = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median", add_indicator=True)),
            (
                "clf",
                RandomForestClassifier(
                    n_estimators=400,
                    class_weight="balanced",
                    random_state=seed,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    xgb = XGBClassifier(
        n_estimators=400,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.85,
        colsample_bytree=0.85,
        objective="multi:softprob",
        num_class=len(OFFICIAL_CLASSES),
        eval_metric="mlogloss",
        random_state=seed,
        n_jobs=-1,
    )
    return {"RandomForest": rf, "XGBoost": xgb}


def plot_confusion_matrix(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: list[str],
    title: str,
    out_path: Path,
) -> None:
    cm = confusion_matrix(y_true, y_pred, labels=list(range(len(class_names))))
    fig, ax = plt.subplots(figsize=(7.5, 6))
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=class_names,
        yticklabels=class_names,
        ax=ax,
    )
    ax.set_xlabel("Predicted Label")
    ax.set_ylabel("True Label")
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_ablation_comparison(ablation_df: pd.DataFrame, out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(10.5, 5.5))
    sns.barplot(data=ablation_df, x="subset", y="macro_f1", hue="model", ax=ax)
    ax.set_ylim(0.0, 1.05)
    ax.set_ylabel("Macro-F1 Score")
    ax.set_xlabel("Feature Subset")
    ax.set_title("Ablation Study: Static vs Logcat vs Strace vs Full Hybrid")
    plt.xticks(rotation=25, ha="right")
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def compute_and_save_shap(
    best_model_name: str,
    best_model: Any,
    X_test: pd.DataFrame,
    results_dir: Path,
) -> None:
    """Compute TreeExplainer global feature importance and save summary chart + CSV."""
    try:
        if best_model_name == "RandomForest":
            imputer = best_model.named_steps["imputer"]
            clf = best_model.named_steps["clf"]
            X_eval_arr = imputer.transform(X_test)
            feat_names = list(imputer.get_feature_names_out(X_test.columns))
            explainer = shap.TreeExplainer(clf)
            shap_vals = explainer.shap_values(X_eval_arr)
            X_plot = pd.DataFrame(X_eval_arr, columns=feat_names)
        else:
            feat_names = list(X_test.columns)
            explainer = shap.TreeExplainer(best_model)
            shap_vals = explainer.shap_values(X_test)
            X_plot = X_test

        # Normalize SHAP output across multi-class shapes:
        # Either list[array(n_samples, n_features)] or ndarray(n_samples, n_features, n_classes)
        if isinstance(shap_vals, list):
            mean_abs = np.mean([np.abs(sv).mean(axis=0) for sv in shap_vals], axis=0)
        else:
            arr = np.asarray(shap_vals)
            if arr.ndim == 3:
                mean_abs = np.abs(arr).mean(axis=(0, 2))
            else:
                mean_abs = np.abs(arr).mean(axis=0)

        shap_df = pd.DataFrame({"feature": feat_names, "mean_abs_shap": mean_abs}).sort_values(
            "mean_abs_shap", ascending=False
        )
        shap_df.to_csv(results_dir / "shap_top_features.csv", index=False)

        top20 = shap_df.head(20).iloc[::-1]
        fig, ax = plt.subplots(figsize=(9, 6.5))
        ax.barh(top20["feature"], top20["mean_abs_shap"], color="#2b6cb0")
        ax.set_xlabel("Mean |SHAP value| (average impact on model output)")
        ax.set_title(f"Top 20 Most Influential Features ({best_model_name} - Full Hybrid)")
        fig.tight_layout()
        fig.savefig(results_dir / "shap_summary.png", dpi=150)
        plt.close(fig)
        _ = X_plot
    except Exception as exc:
        print(f"[WARN] SHAP computation failed: {type(exc).__name__}: {exc}", file=sys.stderr)


def summarize_resource_usage(manifest_csv: Path, out_json: Path) -> None:
    if not manifest_csv.is_file():
        return
    mdf = pd.read_csv(manifest_csv)
    ok = mdf[mdf["status"] == "SUCCESS"]
    summary = {
        "total_runs": int(len(mdf)),
        "status_counts": {str(k): int(v) for k, v in mdf["status"].value_counts().to_dict().items()},
        "success_avg_boot_sec": round(float(ok["boot_sec"].dropna().mean()), 2) if not ok.empty else None,
        "success_avg_wall_sec": round(float(ok["total_wall_sec"].dropna().mean()), 2) if not ok.empty else None,
        "success_avg_cpu_pct": round(float(ok["avg_cpu_pct"].dropna().mean()), 2) if not ok["avg_cpu_pct"].dropna().empty else None,
        "success_avg_max_mem_mb": round(float(ok["max_mem_mb"].dropna().mean()), 2) if not ok["max_mem_mb"].dropna().empty else None,
        "success_peak_mem_mb": round(float(ok["max_mem_mb"].dropna().max()), 2) if not ok["max_mem_mb"].dropna().empty else None,
    }
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Train and evaluate RF & XGBoost models with group-safe split, ablation study, and SHAP."
    )
    parser.add_argument("--hybrid-csv", type=Path, default=PROJECT_ROOT / "data" / "hybrid_dataset.csv")
    parser.add_argument("--schema-json", type=Path, default=PROJECT_ROOT / "models" / "feature_schema.json")
    parser.add_argument("--manifest-csv", type=Path, default=PROJECT_ROOT / "data" / "dynamic_run_manifest.csv")
    parser.add_argument("--model-out", type=Path, default=PROJECT_ROOT / "models" / "model.joblib")
    parser.add_argument("--results-dir", type=Path, default=PROJECT_ROOT / "results")
    parser.add_argument("--seed", type=int, default=42)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    for p in (args.hybrid_csv, args.schema_json):
        if not p.is_file():
            print(f"[ERROR] Missing required file: {p}", file=sys.stderr)
            return 1

    schema = json.loads(args.schema_json.read_text(encoding="utf-8"))
    df = pd.read_csv(args.hybrid_csv)
    df = df[df["label"].isin(OFFICIAL_CLASSES)].copy()
    if len(df) < 10:
        print(f"[ERROR] Not enough clean SUCCESS rows in {args.hybrid_csv}: {len(df)}", file=sys.stderr)
        return 1

    label_to_idx = {cls: i for i, cls in enumerate(OFFICIAL_CLASSES)}
    y_all = df["label"].map(label_to_idx).values

    groups_cfg = schema["feature_groups"]
    static_cols = [c for c in groups_cfg["static"] if c in df.columns]
    logcat_cols = [c for c in groups_cfg["logcat"] if c in df.columns]
    strace_cols = [c for c in groups_cfg["strace"] if c in df.columns]
    runtime_cols = [c for c in groups_cfg["runtime"] if c in df.columns]

    subsets: dict[str, list[str]] = {
        "Static_Only": static_cols,
        "Logcat_Only": logcat_cols,
        "Strace_Only": strace_cols,
        "Dynamic_Only": [*logcat_cols, *strace_cols, *runtime_cols],
        "Static_Plus_Logcat": [*static_cols, *logcat_cols],
        "Static_Plus_Strace": [*static_cols, *strace_cols],
        "Full_Hybrid": [*static_cols, *logcat_cols, *strace_cols, *runtime_cols],
    }

    for col in subsets["Full_Hybrid"]:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    train_idx, test_idx, split_strategy = split_train_test_group_safe(df, seed=args.seed)
    print(f"Dataset size: {len(df)} | Split: {split_strategy} | Train={len(train_idx)}, Test={len(test_idx)}")

    args.results_dir.mkdir(parents=True, exist_ok=True)
    ablation_rows: list[dict[str, Any]] = []
    full_hybrid_models: dict[str, tuple[Any, dict[str, Any], np.ndarray]] = {}

    for subset_name, cols in subsets.items():
        if not cols:
            continue
        X_train = df.iloc[train_idx][cols]
        X_test = df.iloc[test_idx][cols]
        y_train = y_all[train_idx]
        y_test = y_all[test_idx]

        for model_name, model in make_models(args.seed).items():
            model.fit(X_train, y_train)
            y_pred = model.predict(X_test)
            metrics = compute_metrics(y_test, y_pred, OFFICIAL_CLASSES)
            ablation_rows.append(
                {
                    "subset": subset_name,
                    "model": model_name,
                    "num_features": len(cols),
                    **metrics,
                }
            )
            if subset_name == "Full_Hybrid":
                full_hybrid_models[model_name] = (model, metrics, y_pred)

    ablation_df = pd.DataFrame(ablation_rows)
    ablation_df.to_csv(args.results_dir / "ablation_results.csv", index=False)
    plot_ablation_comparison(ablation_df, args.results_dir / "ablation_comparison.png")

    print("\n=== Ablation & Comparison Results ===")
    print(ablation_df.to_string(index=False))

    # Reports and confusion matrices for Full Hybrid RF and XGBoost
    y_test = y_all[test_idx]
    report_lines = [
        f"Split Strategy: {split_strategy}",
        f"Train Samples : {len(train_idx)}",
        f"Test Samples  : {len(test_idx)}",
        "",
    ]

    best_name = max(
        full_hybrid_models.keys(),
        key=lambda k: (full_hybrid_models[k][1]["macro_f1"], full_hybrid_models[k][1]["accuracy"]),
    )
    best_model, best_metrics, _ = full_hybrid_models[best_name]

    for m_name, (_, metrics, y_pred) in full_hybrid_models.items():
        short = "rf" if m_name == "RandomForest" else "xgb"
        plot_confusion_matrix(
            y_test,
            y_pred,
            OFFICIAL_CLASSES,
            f"Full Hybrid Confusion Matrix ({m_name} | Macro-F1={metrics['macro_f1']:.3f})",
            args.results_dir / f"confusion_matrix_{short}.png",
        )
        cls_rep = classification_report(
            y_test,
            y_pred,
            labels=list(range(len(OFFICIAL_CLASSES))),
            target_names=OFFICIAL_CLASSES,
            digits=4,
            zero_division=0,
        )
        report_lines.extend([f"--- {m_name} (Full Hybrid) ---", f"Metrics: {metrics}", cls_rep, ""])

    (args.results_dir / "classification_report.txt").write_text("\n".join(report_lines), encoding="utf-8")

    # SHAP on best Full Hybrid model
    full_cols = subsets["Full_Hybrid"]
    compute_and_save_shap(best_name, best_model, df.iloc[test_idx][full_cols], args.results_dir)

    # Resource usage summary (Suggestion #4)
    summarize_resource_usage(args.manifest_csv, args.results_dir / "resource_usage_summary.json")

    # Save best Full Hybrid model bundle & update feature_schema.json
    args.model_out.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "model": best_model,
        "model_name": best_name,
        "classes": OFFICIAL_CLASSES,
        "feature_columns": full_cols,
        "metrics": best_metrics,
        "split_strategy": split_strategy,
    }
    joblib.dump(bundle, args.model_out)

    schema["feature_columns"] = full_cols
    schema["best_model_name"] = best_name
    schema["best_model_metrics"] = best_metrics
    args.schema_json.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    print(f"\nBest Full Hybrid model: {best_name} -> {args.model_out}")
    print(f"Best Metrics: {best_metrics}")
    print(f"Saved artifacts under: {args.results_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
