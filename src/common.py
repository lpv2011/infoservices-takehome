from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import yaml


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config.yaml"


def resolve_project_path(path: str | Path) -> Path:
    """
    Resolve a path relative to the project root unless it is already absolute.
    """
    path = Path(path)
    if path.is_absolute():
        return path
    return PROJECT_ROOT / path


def ensure_dir(path: str | Path) -> Path:
    """
    Create a directory if it does not already exist and return the resolved path.
    """
    resolved = resolve_project_path(path)
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def ensure_parent_dir(path: str | Path) -> Path:
    """
    Create the parent directory for a file path and return the resolved file path.
    """
    resolved = resolve_project_path(path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return resolved


def load_config(path: str | Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """
    Load YAML configuration.
    """
    resolved = resolve_project_path(path)
    if not resolved.exists():
        raise FileNotFoundError(f"Config file not found: {resolved}")

    with resolved.open("r", encoding="utf-8") as handle:
        config = yaml.safe_load(handle) or {}

    return config


def set_random_seed(seed: int) -> None:
    """
    Set random seeds for deterministic-ish local runs.
    """
    random.seed(seed)
    np.random.seed(seed)


def read_csv(path: str | Path, **kwargs: Any) -> pd.DataFrame:
    """
    Read a CSV file from a project-relative or absolute path.
    """
    resolved = resolve_project_path(path)
    if not resolved.exists():
        raise FileNotFoundError(f"CSV file not found: {resolved}")

    return pd.read_csv(resolved, **kwargs)


def write_csv(df: pd.DataFrame, path: str | Path, **kwargs: Any) -> Path:
    """
    Write a DataFrame to CSV.
    """
    resolved = ensure_parent_dir(path)
    df.to_csv(resolved, index=False, **kwargs)
    return resolved


def read_json(path: str | Path) -> Any:
    """
    Read a JSON file.
    """
    resolved = resolve_project_path(path)
    if not resolved.exists():
        raise FileNotFoundError(f"JSON file not found: {resolved}")

    with resolved.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(data: Any, path: str | Path, indent: int = 2) -> Path:
    """
    Write JSON with stable formatting.
    """
    resolved = ensure_parent_dir(path)
    with resolved.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=indent, sort_keys=False)
        handle.write("\n")
    return resolved


def read_text(path: str | Path) -> str:
    """
    Read a UTF-8 text file.
    """
    resolved = resolve_project_path(path)
    if not resolved.exists():
        raise FileNotFoundError(f"Text file not found: {resolved}")

    return resolved.read_text(encoding="utf-8")


def write_text(text: str, path: str | Path) -> Path:
    """
    Write a UTF-8 text file.
    """
    resolved = ensure_parent_dir(path)
    resolved.write_text(text, encoding="utf-8")
    return resolved


def get_data_file(config: dict[str, Any], key: str, data_dir: str | Path | None = None) -> Path:
    """
    Resolve one of the configured data files.

    Example:
        get_data_file(config, "auth")
    """
    base_dir = data_dir or config["paths"]["data_dir"]
    filename = config["files"][key]
    return resolve_project_path(Path(base_dir) / filename)


def add_common_args(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """
    Add common CLI arguments used by most scripts.
    """
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to config.yaml. Defaults to project config.yaml.",
    )
    return parser


def normalize_bool_series(series: pd.Series) -> pd.Series:
    """
    Normalize common true/false string values into booleans.

    Unknown or missing values are treated as False.
    """
    return (
        series.astype(str)
        .str.strip()
        .str.lower()
        .map({"true": True, "false": False, "1": True, "0": False, "yes": True, "no": False})
        .fillna(False)
        .astype(bool)
    )


def safe_divide(numerator: pd.Series | float | int, denominator: pd.Series | float | int) -> Any:
    """
    Divide while avoiding inf/NaN values.
    """
    result = np.divide(numerator, denominator)
    if isinstance(result, np.ndarray):
        result = np.nan_to_num(result, nan=0.0, posinf=0.0, neginf=0.0)
    elif pd.isna(result) or result in (np.inf, -np.inf):
        result = 0.0

    return result


def stringify_top_features(features: list[str], limit: int = 5) -> str:
    """
    Convert a feature list to the compact comma-separated format required by outputs.
    """
    return ",".join(features[:limit])