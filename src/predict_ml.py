from __future__ import annotations

import argparse
from typing import Any

import joblib
import pandas as pd

from common import add_common_args, load_config, resolve_project_path, write_csv
from features import build_features


def get_classifier_importance_lookup(artifact: dict[str, Any]) -> dict[str, float]:
    importance_rows = artifact.get("feature_importance", [])
    return {
        row["feature"]: float(row.get("importance", 0.0))
        for row in importance_rows
        if "feature" in row
    }


def choose_top_features_for_row(
    row: pd.Series,
    feature_columns: list[str],
    global_importance: dict[str, float],
    limit: int = 5,
) -> str:
    """
    Pick row-relevant top features.

    We prefer features with non-zero values, ordered by:
    1. entity's feature value,
    2. global model importance,
    3. feature name for deterministic tie-breaking.
    """
    candidates = []

    for feature in feature_columns:
        value = row.get(feature, 0)
        try:
            numeric_value = float(value)
        except TypeError:
            numeric_value = 0.0
        except ValueError:
            numeric_value = 0.0

        if numeric_value != 0:
            candidates.append(
                {
                    "feature": feature,
                    "value": abs(numeric_value),
                    "importance": global_importance.get(feature, 0.0),
                }
            )

    if not candidates:
        candidates = [
            {
                "feature": feature,
                "value": 0.0,
                "importance": global_importance.get(feature, 0.0),
            }
            for feature in feature_columns
        ]

    candidates = sorted(
        candidates,
        key=lambda item: (
            item["importance"],
            item["value"],
            item["feature"],
        ),
        reverse=True,
    )

    return ",".join(item["feature"] for item in candidates[:limit])


def align_features(feature_table: pd.DataFrame, feature_columns: list[str]) -> pd.DataFrame:
    """
    Ensure prediction matrix has exactly the training feature columns.
    """
    aligned = feature_table.copy()

    for column in feature_columns:
        if column not in aligned.columns:
            aligned[column] = 0

    return aligned[feature_columns].apply(pd.to_numeric, errors="coerce").fillna(0)


def main() -> None:
    parser = argparse.ArgumentParser(description="Score entities with the trained ML detector.")
    add_common_args(parser)
    parser.add_argument("--data", required=True, help="Directory containing normalized data tables.")
    parser.add_argument("--model", required=True, help="Path to trained model artifact.")
    parser.add_argument("--output", required=True, help="Output CSV path for ML predictions.")
    args = parser.parse_args()

    # Config is loaded for consistency and future compatibility.
    load_config(args.config)

    artifact = joblib.load(resolve_project_path(args.model))
    model = artifact["model"]
    feature_columns = artifact["feature_columns"]
    threshold = float(artifact["threshold"])
    importance_lookup = get_classifier_importance_lookup(artifact)

    feature_table = build_features(args.data, include_labels=True)
    x = align_features(feature_table, feature_columns)

    if hasattr(model, "predict_proba"):
        scores = model.predict_proba(x)[:, 1]
    else:
        scores = model.decision_function(x)

    predictions = (scores >= threshold).astype(int)

    output = feature_table[["entity_id", "entity_type"]].copy()
    output["ml_score"] = scores.round(6)
    output["ml_prediction"] = predictions.astype(int)
    output["top_features"] = [
        choose_top_features_for_row(row, feature_columns, importance_lookup)
        for _, row in feature_table.iterrows()
    ]

    if "label" in feature_table.columns:
        output["label"] = feature_table["label"].astype(int)

    if "attack_stage" in feature_table.columns:
        output["attack_stage"] = feature_table["attack_stage"].astype(str)

    output = output.sort_values(
        ["ml_prediction", "ml_score", "entity_type", "entity_id"],
        ascending=[False, False, True, True],
    ).reset_index(drop=True)

    write_csv(output, args.output)

    print(f"Wrote ML predictions to: {resolve_project_path(args.output)}")
    print(f"Scored entities: {len(output)}")
    print(f"Predicted suspicious: {int(output['ml_prediction'].sum())}")


if __name__ == "__main__":
    main()