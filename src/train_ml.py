from __future__ import annotations

import argparse
from typing import Any

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from common import add_common_args, ensure_parent_dir, load_config, resolve_project_path, set_random_seed, write_text
from features import get_feature_columns, build_features


def can_stratify(y: pd.Series) -> bool:
    counts = y.value_counts()
    return len(counts) > 1 and counts.min() >= 2


def build_model(config: dict[str, Any]) -> Pipeline:
    ml_config = config["ml"]

    classifier = RandomForestClassifier(
        n_estimators=int(ml_config.get("n_estimators", 300)),
        max_depth=ml_config.get("max_depth", 8),
        class_weight=ml_config.get("class_weight", "balanced"),
        random_state=int(config["project"]["random_seed"]),
        min_samples_leaf=1,
        n_jobs=-1,
    )

    # StandardScaler is not required for Random Forests, but keeping it in the
    # pipeline makes future model swaps simpler. with_mean=False is safe for all shapes.
    return Pipeline(
        steps=[
            ("scaler", StandardScaler(with_mean=False)),
            ("classifier", classifier),
        ]
    )


def get_feature_importance(model: Pipeline, feature_columns: list[str], top_n: int = 20) -> pd.DataFrame:
    classifier = model.named_steps["classifier"]

    if not hasattr(classifier, "feature_importances_"):
        return pd.DataFrame(columns=["feature", "importance"])

    importance = pd.DataFrame(
        {
            "feature": feature_columns,
            "importance": classifier.feature_importances_,
        }
    )

    return importance.sort_values("importance", ascending=False).head(top_n).reset_index(drop=True)


def format_confusion_matrix(matrix: Any) -> str:
    if matrix.shape == (2, 2):
        tn, fp, fn, tp = matrix.ravel()
        return f"""| Metric | Count |
| --- | ---: |
| True negatives | {tn} |
| False positives | {fp} |
| False negatives | {fn} |
| True positives | {tp} |
"""

    return f"```text\n{matrix}\n```"


def write_training_summary(
    output_path: str,
    feature_table: pd.DataFrame,
    feature_columns: list[str],
    threshold: float,
    y_test: pd.Series,
    y_score: Any,
    y_pred: Any,
    feature_importance: pd.DataFrame,
    split_note: str,
) -> None:
    precision = precision_score(y_test, y_pred, zero_division=0)
    recall = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)

    if len(set(y_test)) > 1:
        pr_auc = average_precision_score(y_test, y_score)
        pr_auc_text = f"{pr_auc:.4f}"
    else:
        pr_auc_text = "not available because test split contains one class"

    matrix = confusion_matrix(y_test, y_pred)

    top_features_md = feature_importance.to_markdown(index=False) if not feature_importance.empty else "No importances available."

    label_counts = feature_table["label"].value_counts().sort_index()
    label_rows = "\n".join(f"| {label} | {count} |" for label, count in label_counts.items())

    summary = f"""# ML Training Summary

## Dataset

| Item | Value |
| --- | ---: |
| Entity rows | {len(feature_table)} |
| Feature columns | {len(feature_columns)} |
| Positive labels | {int(feature_table["label"].sum())} |
| Negative labels | {int((feature_table["label"] == 0).sum())} |

## Label Distribution

| Label | Count |
| --- | ---: |
{label_rows}

## Split Strategy

{split_note}

The split is stratified when class counts allow it. This compact lab has a small number of suspicious entities, so metrics should be interpreted as prototype diagnostics rather than production-quality validation.

## Threshold

The prediction threshold is `{threshold:.2f}`.

This favors recall over strict precision because a SOC triage prototype should generally avoid missing likely malicious entities.

## Test Metrics

| Metric | Value |
| --- | ---: |
| Precision | {precision:.4f} |
| Recall | {recall:.4f} |
| F1 | {f1:.4f} |
| PR-AUC | {pr_auc_text} |

## Confusion Matrix

{format_confusion_matrix(matrix)}

## Classification Report
text {classification_report(y_test, y_pred, zero_division=0)}

## Top Feature Importances

{top_features_md}

## Leakage Controls

The model excludes label-only fields such as `attack_stage`, `first_seen`, and `last_seen`.

The model uses deterministic behavioral indicators from authentication, process, DNS, and network-flow telemetry.

Free-text log fields are not embedded directly into the model. They are converted only into constrained indicators such as encoded-command or suspicious-domain counts.
"""

    write_text(summary, output_path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Train classical ML suspiciousness detector.")
    add_common_args(parser)
    parser.add_argument("--data", required=True, help="Directory containing normalized data tables.")
    parser.add_argument("--model", required=True, help="Output path for trained model artifact.")
    args = parser.parse_args()

    config = load_config(args.config)
    seed = int(config["project"]["random_seed"])
    set_random_seed(seed)

    threshold = float(config["ml"].get("threshold", 0.45))
    test_size = float(config["ml"].get("test_size", 0.35))

    feature_table = build_features(args.data, include_labels=True)
    feature_columns = get_feature_columns(feature_table)

    if not feature_columns:
        raise ValueError("No numeric feature columns were generated.")

    x = feature_table[feature_columns].copy()
    y = feature_table["label"].astype(int).copy()

    if y.nunique() < 2:
        raise ValueError("Training requires at least two label classes.")

    stratify = y if can_stratify(y) else None
    split_note = (
        f"Used train/test split with test_size={test_size} and stratification."
        if stratify is not None
        else f"Used train/test split with test_size={test_size} without stratification because at least one class has fewer than two rows."
    )

    x_train, x_test, y_train, y_test, train_index, test_index = train_test_split(
        x,
        y,
        feature_table.index,
        test_size=test_size,
        random_state=seed,
        stratify=stratify,
    )

    model = build_model(config)
    model.fit(x_train, y_train)

    y_score = model.predict_proba(x_test)[:, 1]
    y_pred = (y_score >= threshold).astype(int)

    feature_importance = get_feature_importance(model, feature_columns)

    artifact = {
        "model": model,
        "feature_columns": feature_columns,
        "threshold": threshold,
        "model_type": config["ml"].get("model_type", "random_forest"),
        "training_rows": int(len(x_train)),
        "test_rows": int(len(x_test)),
        "train_entity_ids": feature_table.loc[train_index, "entity_id"].tolist(),
        "test_entity_ids": feature_table.loc[test_index, "entity_id"].tolist(),
        "feature_importance": feature_importance.to_dict(orient="records"),
    }

    model_path = ensure_parent_dir(args.model)
    joblib.dump(artifact, model_path)

    write_training_summary(
        output_path="outputs/training_summary.md",
        feature_table=feature_table,
        feature_columns=feature_columns,
        threshold=threshold,
        y_test=y_test,
        y_score=y_score,
        y_pred=y_pred,
        feature_importance=feature_importance,
        split_note=split_note,
    )

    print(f"Trained model written to: {resolve_project_path(args.model)}")
    print("Training summary written to: outputs/training_summary.md")


if __name__ == "__main__":
    main()