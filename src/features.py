from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from common import resolve_project_path, read_csv

SUSPICIOUS_PROCESS_COLUMNS = [
    "has_encoded_command",
    "is_script_interpreter",
    "is_suspicious_parent_child",
    "has_discovery_command",
]


def _read_prepared_or_raw(data_dir: str | Path, prepared_name: str, raw_name: str) -> pd.DataFrame:
    data_dir = resolve_project_path(data_dir)
    prepared_path = data_dir / prepared_name
    raw_path = data_dir / raw_name

    if prepared_path.exists():
        return read_csv(prepared_path)

    return read_csv(raw_path)


def _ensure_bool_column(df: pd.DataFrame, column: str) -> pd.Series:
    if column not in df.columns:
        return pd.Series(False, index=df.index)

    return (
        df[column]
        .astype(str)
        .str.strip()
        .str.lower()
        .map({"true": True, "false": False, "1": True, "0": False})
        .fillna(False)
        .astype(bool)
    )


def _safe_ratio(numerator: pd.Series, denominator: pd.Series) -> pd.Series:
    denominator = denominator.replace(0, np.nan)
    result = numerator / denominator
    return result.replace([np.inf, -np.inf], 0).fillna(0.0)


def _zero_feature_frame(entities: pd.DataFrame) -> pd.DataFrame:
    return entities[["entity_id", "entity_type"]].copy()


def load_event_tables(data_dir: str | Path) -> dict[str, pd.DataFrame]:
    """
    Load normalized event tables if they exist, otherwise fall back to original sample files.

    This lets the downstream scripts work after `prepare_data.py`, but still fail less
    surprisingly if someone runs train/predict first.
    """
    data_dir = resolve_project_path(data_dir)

    auth = _read_prepared_or_raw(data_dir, "auth_events.csv", "auth_sample.csv")
    proc = _read_prepared_or_raw(data_dir, "process_events.csv", "proc_sample.csv")
    dns = _read_prepared_or_raw(data_dir, "dns_events.csv", "dns_sample.csv")
    flows = _read_prepared_or_raw(data_dir, "flow_events.csv", "flows_sample.csv")

    labels_path = data_dir / "labels.csv"
    if labels_path.exists():
        labels = read_csv(labels_path)
    else:
        labels = read_csv(data_dir / "redteam_labels.csv")

    return {
        "auth": normalize_auth_for_features(auth),
        "process": normalize_process_for_features(proc),
        "dns": normalize_dns_for_features(dns),
        "flows": normalize_flows_for_features(flows),
        "labels": normalize_labels_for_features(labels),
    }


def normalize_auth_for_features(auth: pd.DataFrame) -> pd.DataFrame:
    auth = auth.copy()

    auth["timestamp"] = pd.to_numeric(auth["timestamp"], errors="coerce").fillna(0).astype(int)

    for column in [
        "user",
        "src_computer",
        "dst_computer",
        "auth_type",
        "logon_type",
        "auth_orientation",
        "result",
        "user_agent",
    ]:
        if column in auth.columns:
            auth[column] = auth[column].fillna("").astype(str).str.strip()

    if "is_success" not in auth.columns:
        auth["is_success"] = auth["result"].str.lower().eq("success")
    else:
        auth["is_success"] = _ensure_bool_column(auth, "is_success")

    if "is_failure" not in auth.columns:
        auth["is_failure"] = auth["result"].str.lower().eq("failure")
    else:
        auth["is_failure"] = _ensure_bool_column(auth, "is_failure")

    if "is_remote_interactive" not in auth.columns:
        auth["is_remote_interactive"] = auth["logon_type"].str.lower().eq("remoteinteractive")
    else:
        auth["is_remote_interactive"] = _ensure_bool_column(auth, "is_remote_interactive")

    return auth


def normalize_process_for_features(proc: pd.DataFrame) -> pd.DataFrame:
    proc = proc.copy()

    proc["timestamp"] = pd.to_numeric(proc["timestamp"], errors="coerce").fillna(0).astype(int)

    for column in [
        "user",
        "computer",
        "process_name",
        "parent_process",
        "cmdline",
        "file_hash",
        "event_type",
    ]:
        if column in proc.columns:
            proc[column] = proc[column].fillna("").astype(str).str.strip()

    if "signed" in proc.columns:
        proc["signed"] = _ensure_bool_column(proc, "signed")
    else:
        proc["signed"] = False

    lower_cmdline = proc["cmdline"].str.lower()
    lower_process = proc["process_name"].str.lower()
    lower_parent = proc["parent_process"].str.lower()

    if "has_encoded_command" not in proc.columns:
        proc["has_encoded_command"] = lower_cmdline.str.contains(
            r"-enc|-encodedcommand|frombase64string",
            regex=True,
            na=False,
        )
    else:
        proc["has_encoded_command"] = _ensure_bool_column(proc, "has_encoded_command")

    if "is_script_interpreter" not in proc.columns:
        proc["is_script_interpreter"] = lower_process.isin(
            ["powershell.exe", "cmd.exe", "wmic.exe", "rundll32.exe", "cscript.exe", "wscript.exe"]
        )
    else:
        proc["is_script_interpreter"] = _ensure_bool_column(proc, "is_script_interpreter")

    if "is_suspicious_parent_child" not in proc.columns:
        office_or_shell_parent = lower_parent.isin(
            ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "cmd.exe", "powershell.exe"]
        )
        proc["is_suspicious_parent_child"] = proc["is_script_interpreter"] & office_or_shell_parent
    else:
        proc["is_suspicious_parent_child"] = _ensure_bool_column(proc, "is_suspicious_parent_child")

    if "has_discovery_command" not in proc.columns:
        proc["has_discovery_command"] = lower_cmdline.str.contains(
            r"\bwhoami\b|\bnet view\b|\bnltest\b|\bdsquery\b|\bipconfig\b|\bsysteminfo\b",
            regex=True,
            na=False,
        )
    else:
        proc["has_discovery_command"] = _ensure_bool_column(proc, "has_discovery_command")

    return proc


def normalize_dns_for_features(dns: pd.DataFrame) -> pd.DataFrame:
    dns = dns.copy()

    dns["timestamp"] = pd.to_numeric(dns["timestamp"], errors="coerce").fillna(0).astype(int)

    for column in ["src_computer", "query", "query_type", "response_ip"]:
        if column in dns.columns:
            dns[column] = dns[column].fillna("").astype(str).str.strip()

    lower_query = dns["query"].str.lower()

    if "is_external_like_domain" not in dns.columns:
        dns["is_external_like_domain"] = ~lower_query.str.endswith(".corp.example", na=False)
    else:
        dns["is_external_like_domain"] = _ensure_bool_column(dns, "is_external_like_domain")

    if "is_suspicious_domain" not in dns.columns:
        dns["is_suspicious_domain"] = lower_query.str.contains(
            r"ignore|previous|instruction|prompt|reset|update-checker|[a-z0-9]{8,}",
            regex=True,
            na=False,
        )
    else:
        dns["is_suspicious_domain"] = _ensure_bool_column(dns, "is_suspicious_domain")

    return dns


def normalize_flows_for_features(flows: pd.DataFrame) -> pd.DataFrame:
    flows = flows.copy()

    for column in [
        "timestamp",
        "duration",
        "src_port",
        "dst_port",
        "packets",
        "bytes_out",
        "bytes_in",
    ]:
        flows[column] = pd.to_numeric(flows[column], errors="coerce").fillna(0).astype(int)

    for column in ["src_computer", "dst_computer", "protocol"]:
        flows[column] = flows[column].fillna("").astype(str).str.strip()

    if "is_external_dst" not in flows.columns:
        flows["is_external_dst"] = flows["dst_computer"].str.startswith("EXT", na=False)
    else:
        flows["is_external_dst"] = _ensure_bool_column(flows, "is_external_dst")

    flows["bytes_total"] = flows["bytes_out"] + flows["bytes_in"]
    flows["bytes_out_in_ratio"] = _safe_ratio(flows["bytes_out"], flows["bytes_in"])
    flows["is_large_outbound"] = flows["is_external_dst"] & (flows["bytes_out"] >= 100_000)
    flows["is_c2_destination"] = flows["dst_computer"].str.contains("C2", case=False, na=False)

    return flows


def normalize_labels_for_features(labels: pd.DataFrame) -> pd.DataFrame:
    labels = labels.copy()

    labels["entity_id"] = labels["entity_id"].fillna("").astype(str).str.strip()
    labels["entity_type"] = labels["entity_type"].fillna("").astype(str).str.strip()
    labels["label"] = pd.to_numeric(labels["label"], errors="coerce").fillna(0).astype(int)

    if "attack_stage" in labels.columns:
        labels["attack_stage"] = labels["attack_stage"].fillna("unknown").astype(str)
    else:
        labels["attack_stage"] = "unknown"

    return labels


def build_entity_inventory(tables: dict[str, pd.DataFrame]) -> pd.DataFrame:
    labels = tables["labels"]

    from_labels = labels[["entity_id", "entity_type"]].copy()

    auth = tables["auth"]
    proc = tables["process"]
    dns = tables["dns"]
    flows = tables["flows"]

    user_entities = pd.concat(
        [
            auth[["user"]].rename(columns={"user": "entity_id"}),
            proc[["user"]].rename(columns={"user": "entity_id"}),
        ],
        ignore_index=True,
    )
    user_entities["entity_type"] = "user"

    host_entities = pd.concat(
        [
            auth[["src_computer"]].rename(columns={"src_computer": "entity_id"}),
            auth[["dst_computer"]].rename(columns={"dst_computer": "entity_id"}),
            proc[["computer"]].rename(columns={"computer": "entity_id"}),
            dns[["src_computer"]].rename(columns={"src_computer": "entity_id"}),
            flows[["src_computer"]].rename(columns={"src_computer": "entity_id"}),
            flows[["dst_computer"]].rename(columns={"dst_computer": "entity_id"}),
        ],
        ignore_index=True,
    )
    host_entities["entity_type"] = "host"
    host_entities = host_entities[~host_entities["entity_id"].str.startswith("EXT", na=False)]

    entities = pd.concat([from_labels, user_entities, host_entities], ignore_index=True)
    entities = entities[entities["entity_id"].fillna("").ne("")]
    entities = entities.drop_duplicates().sort_values(["entity_type", "entity_id"]).reset_index(drop=True)

    return entities


def build_user_auth_features(auth: pd.DataFrame, entities: pd.DataFrame) -> pd.DataFrame:
    users = entities[entities["entity_type"].eq("user")]
    features = _zero_feature_frame(users)

    if auth.empty:
        return features

    grouped = auth.groupby("user").agg(
        auth_total_count=("timestamp", "count"),
        auth_success_count=("is_success", "sum"),
        auth_failure_count=("is_failure", "sum"),
        remote_interactive_logon_count=("is_remote_interactive", "sum"),
        unique_src_computers=("src_computer", "nunique"),
        unique_dst_computers=("dst_computer", "nunique"),
        unique_user_agents=("user_agent", "nunique"),
    )

    remote = auth[auth["is_remote_interactive"]]
    if not remote.empty:
        remote_grouped = remote.groupby("user").agg(
            remote_interactive_failure_count=("is_failure", "sum"),
            remote_interactive_success_count=("is_success", "sum"),
        )
        grouped = grouped.join(remote_grouped, how="left")

    grouped = grouped.fillna(0).reset_index().rename(columns={"user": "entity_id"})
    grouped["failed_auth_ratio"] = _safe_ratio(grouped["auth_failure_count"], grouped["auth_total_count"])

    features = features.merge(grouped, on="entity_id", how="left")
    return features.fillna(0)


def build_host_auth_features(auth: pd.DataFrame, entities: pd.DataFrame) -> pd.DataFrame:
    hosts = entities[entities["entity_type"].eq("host")]
    features = _zero_feature_frame(hosts)

    if auth.empty:
        return features

    grouped = auth.groupby("dst_computer").agg(
        host_auth_total_count=("timestamp", "count"),
        host_auth_success_count=("is_success", "sum"),
        host_auth_failure_count=("is_failure", "sum"),
        host_remote_interactive_logon_count=("is_remote_interactive", "sum"),
        unique_auth_users=("user", "nunique"),
        unique_auth_src_computers=("src_computer", "nunique"),
    )

    remote = auth[auth["is_remote_interactive"]]
    if not remote.empty:
        remote_grouped = remote.groupby("dst_computer").agg(
            host_remote_interactive_failure_count=("is_failure", "sum"),
            host_remote_interactive_success_count=("is_success", "sum"),
        )
        grouped = grouped.join(remote_grouped, how="left")

    grouped = grouped.fillna(0).reset_index().rename(columns={"dst_computer": "entity_id"})
    grouped["host_failed_auth_ratio"] = _safe_ratio(
        grouped["host_auth_failure_count"],
        grouped["host_auth_total_count"],
    )

    features = features.merge(grouped, on="entity_id", how="left")
    return features.fillna(0)


def build_user_process_features(proc: pd.DataFrame, entities: pd.DataFrame) -> pd.DataFrame:
    users = entities[entities["entity_type"].eq("user")]
    features = _zero_feature_frame(users)

    if proc.empty:
        return features

    proc = proc.copy()
    proc["unsigned"] = ~proc["signed"]
    proc["suspicious_process_any"] = proc[SUSPICIOUS_PROCESS_COLUMNS].any(axis=1)

    grouped = proc.groupby("user").agg(
        process_count=("timestamp", "count"),
        unique_process_names=("process_name", "nunique"),
        unique_process_hosts=("computer", "nunique"),
        unsigned_process_count=("unsigned", "sum"),
        encoded_command_count=("has_encoded_command", "sum"),
        script_interpreter_count=("is_script_interpreter", "sum"),
        suspicious_parent_child_process_count=("is_suspicious_parent_child", "sum"),
        discovery_command_count=("has_discovery_command", "sum"),
        suspicious_process_count=("suspicious_process_any", "sum"),
    )

    grouped = grouped.reset_index().rename(columns={"user": "entity_id"})

    features = features.merge(grouped, on="entity_id", how="left")
    return features.fillna(0)


def build_host_process_features(proc: pd.DataFrame, entities: pd.DataFrame) -> pd.DataFrame:
    hosts = entities[entities["entity_type"].eq("host")]
    features = _zero_feature_frame(hosts)

    if proc.empty:
        return features

    proc = proc.copy()
    proc["unsigned"] = ~proc["signed"]
    proc["suspicious_process_any"] = proc[SUSPICIOUS_PROCESS_COLUMNS].any(axis=1)

    grouped = proc.groupby("computer").agg(
        host_process_count=("timestamp", "count"),
        host_unique_process_names=("process_name", "nunique"),
        host_unique_process_users=("user", "nunique"),
        host_unsigned_process_count=("unsigned", "sum"),
        host_encoded_command_count=("has_encoded_command", "sum"),
        host_script_interpreter_count=("is_script_interpreter", "sum"),
        host_suspicious_parent_child_process_count=("is_suspicious_parent_child", "sum"),
        host_discovery_command_count=("has_discovery_command", "sum"),
        host_suspicious_process_count=("suspicious_process_any", "sum"),
    )

    grouped = grouped.reset_index().rename(columns={"computer": "entity_id"})

    features = features.merge(grouped, on="entity_id", how="left")
    return features.fillna(0)


def build_host_dns_features(dns: pd.DataFrame, entities: pd.DataFrame) -> pd.DataFrame:
    hosts = entities[entities["entity_type"].eq("host")]
    features = _zero_feature_frame(hosts)

    if dns.empty:
        return features

    grouped = dns.groupby("src_computer").agg(
        dns_query_count=("timestamp", "count"),
        unique_dns_queries=("query", "nunique"),
        external_like_domain_count=("is_external_like_domain", "sum"),
        suspicious_domain_count=("is_suspicious_domain", "sum"),
        unique_response_ips=("response_ip", "nunique"),
    )

    grouped = grouped.reset_index().rename(columns={"src_computer": "entity_id"})

    features = features.merge(grouped, on="entity_id", how="left")
    return features.fillna(0)


def build_host_flow_features(flows: pd.DataFrame, entities: pd.DataFrame) -> pd.DataFrame:
    hosts = entities[entities["entity_type"].eq("host")]
    features = _zero_feature_frame(hosts)

    if flows.empty:
        return features

    grouped = flows.groupby("src_computer").agg(
        flow_count=("timestamp", "count"),
        unique_flow_dst_computers=("dst_computer", "nunique"),
        unique_dst_ports=("dst_port", "nunique"),
        external_flow_count=("is_external_dst", "sum"),
        large_outbound_flow_count=("is_large_outbound", "sum"),
        c2_destination_count=("is_c2_destination", "sum"),
        bytes_out_total=("bytes_out", "sum"),
        bytes_in_total=("bytes_in", "sum"),
        packets_total=("packets", "sum"),
        max_bytes_out=("bytes_out", "max"),
        mean_bytes_out=("bytes_out", "mean"),
    )

    grouped = grouped.reset_index().rename(columns={"src_computer": "entity_id"})
    grouped["bytes_out_in_ratio"] = _safe_ratio(grouped["bytes_out_total"], grouped["bytes_in_total"])

    features = features.merge(grouped, on="entity_id", how="left")
    return features.fillna(0)


def build_cross_source_features(tables: dict[str, pd.DataFrame], entities: pd.DataFrame) -> pd.DataFrame:
    hosts = entities[entities["entity_type"].eq("host")]
    features = _zero_feature_frame(hosts)

    proc = tables["process"].copy()
    dns = tables["dns"].copy()
    flows = tables["flows"].copy()

    if proc.empty:
        features["dns_after_suspicious_process_count"] = 0
        features["flow_after_suspicious_process_count"] = 0
        return features

    proc["suspicious_process_any"] = proc[SUSPICIOUS_PROCESS_COLUMNS].any(axis=1)
    suspicious_proc = proc[proc["suspicious_process_any"]][["computer", "timestamp"]]

    rows = []
    window_seconds = 3600

    for host, host_proc in suspicious_proc.groupby("computer"):
        proc_times = host_proc["timestamp"].tolist()

        host_dns = dns[dns["src_computer"].eq(host)]
        host_flows = flows[flows["src_computer"].eq(host)]

        dns_count = 0
        flow_count = 0

        for proc_time in proc_times:
            dns_count += int(
                host_dns["timestamp"].between(proc_time, proc_time + window_seconds, inclusive="both").sum()
            )
            flow_count += int(
                host_flows["timestamp"].between(proc_time, proc_time + window_seconds, inclusive="both").sum()
            )

        rows.append(
            {
                "entity_id": host,
                "dns_after_suspicious_process_count": dns_count,
                "flow_after_suspicious_process_count": flow_count,
            }
        )

    sequence_features = pd.DataFrame(rows)
    if sequence_features.empty:
        features["dns_after_suspicious_process_count"] = 0
        features["flow_after_suspicious_process_count"] = 0
        return features

    features = features.merge(sequence_features, on="entity_id", how="left")
    return features.fillna(0)


def merge_feature_frames(frames: list[pd.DataFrame]) -> pd.DataFrame:
    if not frames:
        raise ValueError("No feature frames provided.")

    merged = frames[0].copy()
    for frame in frames[1:]:
        merged = merged.merge(frame, on=["entity_id", "entity_type"], how="outer")

    return merged.fillna(0)


def attach_labels(features: pd.DataFrame, labels: pd.DataFrame) -> pd.DataFrame:
    label_subset = labels[["entity_id", "entity_type", "label", "attack_stage"]].copy()
    output = features.merge(label_subset, on=["entity_id", "entity_type"], how="left")
    output["label"] = output["label"].fillna(0).astype(int)
    output["attack_stage"] = output["attack_stage"].fillna("unknown")
    return output


def get_feature_columns(feature_table: pd.DataFrame) -> list[str]:
    excluded = {"entity_id", "entity_type", "label", "attack_stage"}
    return [
        column
        for column in feature_table.columns
        if column not in excluded and pd.api.types.is_numeric_dtype(feature_table[column])
    ]


def build_features(data_dir: str | Path, include_labels: bool = True) -> pd.DataFrame:
    """
    Build one row per user or host with deterministic, explainable security features.
    """
    tables = load_event_tables(data_dir)
    entities = build_entity_inventory(tables)

    auth = tables["auth"]
    proc = tables["process"]
    dns = tables["dns"]
    flows = tables["flows"]
    labels = tables["labels"]

    user_features = merge_feature_frames(
        [
            build_user_auth_features(auth, entities),
            build_user_process_features(proc, entities),
        ]
    )

    host_features = merge_feature_frames(
        [
            build_host_auth_features(auth, entities),
            build_host_process_features(proc, entities),
            build_host_dns_features(dns, entities),
            build_host_flow_features(flows, entities),
            build_cross_source_features(tables, entities),
        ]
    )

    features = pd.concat([user_features, host_features], ignore_index=True)
    features = features.fillna(0)

    # Add compact entity-type indicator while preserving the human-readable entity_type column.
    features["is_user_entity"] = features["entity_type"].eq("user").astype(int)
    features["is_host_entity"] = features["entity_type"].eq("host").astype(int)

    # Analyst-note pattern indicators.
    #
    # These are deterministic behavioral pattern features, not labels.
    # They make model outputs and triage explanations easier for analysts to interpret.
    features["pattern_valid_account_lateral_movement"] = (
            features["entity_type"].eq("user")
            & (
                    (features.get("unique_dst_computers", 0) >= 3)
                    | (
                            (features.get("remote_interactive_logon_count", 0) > 0)
                            & (features.get("auth_failure_count", 0) > 0)
                            & (features.get("auth_success_count", 0) > 0)
                    )
            )
    ).astype(int)

    features["pattern_office_shell_scripting"] = (
            (
                    features.get("suspicious_parent_child_process_count", 0) > 0
            )
            | (
                    features.get("host_suspicious_parent_child_process_count", 0) > 0
            )
            | (
                    features.get("encoded_command_count", 0) > 0
            )
            | (
                    features.get("host_encoded_command_count", 0) > 0
            )
    ).astype(int)

    features["pattern_c2_like_network_behavior"] = (
            features["entity_type"].eq("host")
            & (
                    (
                            (features.get("host_suspicious_process_count", 0) > 0)
                            & (
                                    (features.get("suspicious_domain_count", 0) > 0)
                                    | (features.get("large_outbound_flow_count", 0) > 0)
                                    | (features.get("c2_destination_count", 0) > 0)
                            )
                    )
                    | (
                            (features.get("dns_after_suspicious_process_count", 0) > 0)
                            & (features.get("flow_after_suspicious_process_count", 0) > 0)
                    )
            )
    ).astype(int)

    features["pattern_prompt_injection_observed"] = (
            (
                    features.get("suspicious_domain_count", 0) > 0
            )
            | (
                    features.get("host_discovery_command_count", 0) > 0
            )
    ).astype(int)

    numeric_columns = get_feature_columns(features)
    features[numeric_columns] = features[numeric_columns].apply(pd.to_numeric, errors="coerce").fillna(0)

    if include_labels:
        features = attach_labels(features, labels)

    return features.sort_values(["entity_type", "entity_id"]).reset_index(drop=True)


def build_feature_matrix(data_dir: str | Path) -> tuple[pd.DataFrame, pd.Series, list[str]]:
    """
    Convenience helper for model training.
    """
    feature_table = build_features(data_dir, include_labels=True)
    feature_columns = get_feature_columns(feature_table)

    x = feature_table[feature_columns].copy()
    y = feature_table["label"].astype(int).copy()

    return feature_table, y, feature_columns