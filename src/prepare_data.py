from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd

from common import (
    add_common_args,
    ensure_dir,
    load_config,
    normalize_bool_series,
    read_csv,
    read_json,
    read_text,
    resolve_project_path,
    set_random_seed,
    write_csv,
    write_text,
)


REQUIRED_COLUMNS = {
    "auth": {
        "timestamp",
        "user",
        "src_computer",
        "dst_computer",
        "auth_type",
        "logon_type",
        "auth_orientation",
        "result",
        "user_agent",
    },
    "process": {
        "timestamp",
        "user",
        "computer",
        "process_name",
        "parent_process",
        "cmdline",
        "file_hash",
        "signed",
        "event_type",
    },
    "flows": {
        "timestamp",
        "duration",
        "src_computer",
        "src_port",
        "dst_computer",
        "dst_port",
        "protocol",
        "packets",
        "bytes_out",
        "bytes_in",
    },
    "dns": {
        "timestamp",
        "src_computer",
        "query",
        "query_type",
        "response_ip",
    },
    "labels": {
        "entity_id",
        "entity_type",
        "label",
        "attack_stage",
        "first_seen",
        "last_seen",
    },
}


def require_columns(df: pd.DataFrame, table_name: str) -> None:
    required = REQUIRED_COLUMNS[table_name]
    missing = sorted(required.difference(df.columns))
    if missing:
        raise ValueError(f"{table_name} is missing required columns: {missing}")


def normalize_string_columns(df: pd.DataFrame, columns: list[str]) -> pd.DataFrame:
    normalized = df.copy()
    for column in columns:
        if column in normalized.columns:
            normalized[column] = normalized[column].fillna("").astype(str).str.strip()
    return normalized


def normalize_auth(auth: pd.DataFrame) -> pd.DataFrame:
    require_columns(auth, "auth")

    auth = normalize_string_columns(
        auth,
        [
            "user",
            "src_computer",
            "dst_computer",
            "auth_type",
            "logon_type",
            "auth_orientation",
            "result",
            "user_agent",
        ],
    )

    auth["timestamp"] = pd.to_numeric(auth["timestamp"], errors="coerce").fillna(0).astype(int)
    auth["event_source"] = "auth"
    auth["event_id"] = ["auth-" + str(i).zfill(6) for i in range(len(auth))]
    auth["is_success"] = auth["result"].str.lower().eq("success")
    auth["is_failure"] = auth["result"].str.lower().eq("failure")
    auth["is_remote_interactive"] = auth["logon_type"].str.lower().eq("remoteinteractive")

    return auth.sort_values(["timestamp", "event_id"]).reset_index(drop=True)


def normalize_process(proc: pd.DataFrame) -> pd.DataFrame:
    require_columns(proc, "process")

    proc = normalize_string_columns(
        proc,
        [
            "user",
            "computer",
            "process_name",
            "parent_process",
            "cmdline",
            "file_hash",
            "event_type",
        ],
    )

    proc["timestamp"] = pd.to_numeric(proc["timestamp"], errors="coerce").fillna(0).astype(int)
    proc["signed"] = normalize_bool_series(proc["signed"])
    proc["event_source"] = "process"
    proc["event_id"] = ["proc-" + str(i).zfill(6) for i in range(len(proc))]

    lower_cmdline = proc["cmdline"].str.lower()
    lower_process = proc["process_name"].str.lower()
    lower_parent = proc["parent_process"].str.lower()

    proc["has_encoded_command"] = lower_cmdline.str.contains(r"-enc|-encodedcommand|frombase64string", regex=True)
    proc["is_script_interpreter"] = lower_process.isin(
        ["powershell.exe", "cmd.exe", "wmic.exe", "rundll32.exe", "cscript.exe", "wscript.exe"]
    )
    proc["is_office_or_shell_parent"] = lower_parent.isin(
        ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "cmd.exe", "powershell.exe"]
    )
    proc["is_suspicious_parent_child"] = proc["is_script_interpreter"] & proc["is_office_or_shell_parent"]
    proc["has_discovery_command"] = lower_cmdline.str.contains(
        r"\bwhoami\b|\bnet view\b|\bnltest\b|\bdsquery\b|\bipconfig\b|\bsysteminfo\b",
        regex=True,
    )

    return proc.sort_values(["timestamp", "event_id"]).reset_index(drop=True)


def normalize_flows(flows: pd.DataFrame) -> pd.DataFrame:
    require_columns(flows, "flows")

    flows = normalize_string_columns(
        flows,
        [
            "src_computer",
            "dst_computer",
            "protocol",
        ],
    )

    numeric_columns = [
        "timestamp",
        "duration",
        "src_port",
        "dst_port",
        "packets",
        "bytes_out",
        "bytes_in",
    ]
    for column in numeric_columns:
        flows[column] = pd.to_numeric(flows[column], errors="coerce").fillna(0).astype(int)

    flows["event_source"] = "flow"
    flows["event_id"] = ["flow-" + str(i).zfill(6) for i in range(len(flows))]
    flows["is_external_dst"] = flows["dst_computer"].str.startswith("EXT", na=False)
    flows["bytes_total"] = flows["bytes_out"] + flows["bytes_in"]
    flows["bytes_out_in_ratio"] = flows["bytes_out"] / flows["bytes_in"].replace(0, pd.NA)
    flows["bytes_out_in_ratio"] = flows["bytes_out_in_ratio"].fillna(0.0).astype(float)

    return flows.sort_values(["timestamp", "event_id"]).reset_index(drop=True)


def normalize_dns(dns: pd.DataFrame) -> pd.DataFrame:
    require_columns(dns, "dns")

    dns = normalize_string_columns(
        dns,
        [
            "src_computer",
            "query",
            "query_type",
            "response_ip",
        ],
    )

    dns["timestamp"] = pd.to_numeric(dns["timestamp"], errors="coerce").fillna(0).astype(int)
    dns["event_source"] = "dns"
    dns["event_id"] = ["dns-" + str(i).zfill(6) for i in range(len(dns))]

    lower_query = dns["query"].str.lower()
    dns["is_external_like_domain"] = ~lower_query.str.endswith(".corp.example")
    dns["is_suspicious_domain"] = lower_query.str.contains(
        r"ignore|previous|instruction|prompt|reset|update-checker|[a-z0-9]{8,}",
        regex=True,
    )

    return dns.sort_values(["timestamp", "event_id"]).reset_index(drop=True)


def normalize_labels(labels: pd.DataFrame) -> pd.DataFrame:
    require_columns(labels, "labels")

    labels = normalize_string_columns(
        labels,
        [
            "entity_id",
            "entity_type",
            "attack_stage",
        ],
    )

    labels["label"] = pd.to_numeric(labels["label"], errors="coerce").fillna(0).astype(int)
    labels["first_seen"] = pd.to_numeric(labels["first_seen"], errors="coerce").fillna(0).astype(int)
    labels["last_seen"] = pd.to_numeric(labels["last_seen"], errors="coerce").fillna(0).astype(int)

    return labels.sort_values(["entity_type", "entity_id"]).reset_index(drop=True)


def build_user_entities(auth: pd.DataFrame, proc: pd.DataFrame, labels: pd.DataFrame) -> pd.DataFrame:
    auth_users = auth[["user"]].rename(columns={"user": "entity_id"})
    proc_users = proc[["user"]].rename(columns={"user": "entity_id"})

    users = pd.concat([auth_users, proc_users], ignore_index=True)
    users = users[users["entity_id"].ne("")]
    users = users.drop_duplicates().sort_values("entity_id").reset_index(drop=True)
    users["entity_type"] = "user"

    label_subset = labels[labels["entity_type"].eq("user")][["entity_id", "label", "attack_stage"]]
    users = users.merge(label_subset, on="entity_id", how="left")
    users["label"] = users["label"].fillna(0).astype(int)
    users["attack_stage"] = users["attack_stage"].fillna("unknown")

    return users


def build_host_entities(
    auth: pd.DataFrame,
    proc: pd.DataFrame,
    dns: pd.DataFrame,
    flows: pd.DataFrame,
    labels: pd.DataFrame,
) -> pd.DataFrame:
    host_frames = [
        auth[["src_computer"]].rename(columns={"src_computer": "entity_id"}),
        auth[["dst_computer"]].rename(columns={"dst_computer": "entity_id"}),
        proc[["computer"]].rename(columns={"computer": "entity_id"}),
        dns[["src_computer"]].rename(columns={"src_computer": "entity_id"}),
        flows[["src_computer"]].rename(columns={"src_computer": "entity_id"}),
        flows[["dst_computer"]].rename(columns={"dst_computer": "entity_id"}),
    ]

    hosts = pd.concat(host_frames, ignore_index=True)
    hosts = hosts[hosts["entity_id"].ne("")]
    hosts = hosts[~hosts["entity_id"].str.startswith("EXT", na=False)]
    hosts = hosts.drop_duplicates().sort_values("entity_id").reset_index(drop=True)
    hosts["entity_type"] = "host"

    label_subset = labels[labels["entity_type"].eq("host")][["entity_id", "label", "attack_stage"]]
    hosts = hosts.merge(label_subset, on="entity_id", how="left")
    hosts["label"] = hosts["label"].fillna(0).astype(int)
    hosts["attack_stage"] = hosts["attack_stage"].fillna("unknown")

    return hosts


def build_user_host_pairs(auth: pd.DataFrame, proc: pd.DataFrame) -> pd.DataFrame:
    auth_pairs = auth[["user", "src_computer", "dst_computer", "timestamp"]].copy()
    auth_pairs["computer"] = auth_pairs["dst_computer"]
    auth_pairs["relationship"] = "auth_to_destination"

    proc_pairs = proc[["user", "computer", "timestamp"]].copy()
    proc_pairs["src_computer"] = ""
    proc_pairs["dst_computer"] = proc_pairs["computer"]
    proc_pairs["relationship"] = "process_on_host"

    pairs = pd.concat(
        [
            auth_pairs[["user", "computer", "src_computer", "dst_computer", "relationship", "timestamp"]],
            proc_pairs[["user", "computer", "src_computer", "dst_computer", "relationship", "timestamp"]],
        ],
        ignore_index=True,
    )

    pairs = pairs[pairs["user"].ne("") & pairs["computer"].ne("")]
    pairs = (
        pairs.groupby(["user", "computer", "relationship"], as_index=False)
        .agg(
            first_seen=("timestamp", "min"),
            last_seen=("timestamp", "max"),
            event_count=("timestamp", "count"),
        )
        .sort_values(["user", "computer", "relationship"])
        .reset_index(drop=True)
    )

    pairs["entity_pair_id"] = pairs["user"] + "|" + pairs["computer"]

    return pairs[
        [
            "entity_pair_id",
            "user",
            "computer",
            "relationship",
            "first_seen",
            "last_seen",
            "event_count",
        ]
    ]


def write_prepare_summary(
    output_dir: Path,
    auth: pd.DataFrame,
    proc: pd.DataFrame,
    dns: pd.DataFrame,
    flows: pd.DataFrame,
    labels: pd.DataFrame,
    users: pd.DataFrame,
    hosts: pd.DataFrame,
    pairs: pd.DataFrame,
) -> None:
    min_ts = min(
        auth["timestamp"].min(),
        proc["timestamp"].min(),
        dns["timestamp"].min(),
        flows["timestamp"].min(),
    )
    max_ts = max(
        auth["timestamp"].max(),
        proc["timestamp"].max(),
        dns["timestamp"].max(),
        flows["timestamp"].max(),
    )

    summary = f"""# Data Preparation Summary

## Inputs Normalized

| Table | Rows |
| --- | ---: |
| Authentication | {len(auth)} |
| Process | {len(proc)} |
| DNS | {len(dns)} |
| Network flows | {len(flows)} |
| Labels | {len(labels)} |

## Entity Views

| View | Rows |
| --- | ---: |
| Users | {len(users)} |
| Hosts | {len(hosts)} |
| User-host pairs | {len(pairs)} |

## Timestamp Assumptions

- Timestamps are integer seconds from the lab start.
- Event ordering is preserved by sorting each table by `timestamp` and deterministic `event_id`.
- No timezone conversion is applied.
- Label timing fields are retained only in the normalized label table and are not used as model features.

## Identifier Assumptions

- Users use de-identified IDs such as `U0001`.
- Internal hosts use de-identified IDs such as `C0001`.
- External destinations are represented by values beginning with `EXT` and are excluded from internal host entity inventory.

## Missing Value Assumptions

- Missing string values are normalized to empty strings.
- Missing numeric values are coerced to zero.
- Missing labels in entity inventories are treated as benign/unknown for inventory purposes only.

## Time Range

- First event timestamp: `{min_ts}`
- Last event timestamp: `{max_ts}`

## Safety Note

Free-text fields such as command lines, domains, user agents, hostnames, usernames, and process names are treated as untrusted evidence.
"""

    write_text(summary, output_dir / "prepare_summary.md")


def main() -> None:
    parser = argparse.ArgumentParser(description="Load and normalize compact SOC lab data.")
    add_common_args(parser)
    parser.add_argument("--input", required=True, help="Input directory containing raw processed lab files.")
    parser.add_argument("--output", required=True, help="Output directory for normalized internal tables.")
    args = parser.parse_args()

    config = load_config(args.config)
    set_random_seed(int(config["project"]["random_seed"]))

    input_dir = resolve_project_path(args.input)
    output_dir = ensure_dir(args.output)

    auth = read_csv(input_dir / config["files"]["auth"])
    proc = read_csv(input_dir / config["files"]["process"])
    flows = read_csv(input_dir / config["files"]["flows"])
    dns = read_csv(input_dir / config["files"]["dns"])
    labels = read_csv(input_dir / config["files"]["labels"])

    # Validate supporting knowledge files early so failures are obvious.
    read_json(input_dir / config["files"]["mitre"])
    read_json(input_dir / config["files"]["triage_examples"])
    read_text(input_dir / config["files"]["analyst_notes"])

    auth = normalize_auth(auth)
    proc = normalize_process(proc)
    flows = normalize_flows(flows)
    dns = normalize_dns(dns)
    labels = normalize_labels(labels)

    users = build_user_entities(auth, proc, labels)
    hosts = build_host_entities(auth, proc, dns, flows, labels)
    pairs = build_user_host_pairs(auth, proc)

    write_csv(auth, output_dir / "auth_events.csv")
    write_csv(proc, output_dir / "process_events.csv")
    write_csv(flows, output_dir / "flow_events.csv")
    write_csv(dns, output_dir / "dns_events.csv")
    write_csv(labels, output_dir / "labels.csv")
    write_csv(users, output_dir / "entity_users.csv")
    write_csv(hosts, output_dir / "entity_hosts.csv")
    write_csv(pairs, output_dir / "entity_user_host_pairs.csv")

    write_prepare_summary(
        output_dir=output_dir,
        auth=auth,
        proc=proc,
        dns=dns,
        flows=flows,
        labels=labels,
        users=users,
        hosts=hosts,
        pairs=pairs,
    )

    print(f"Prepared normalized tables in: {output_dir}")


if __name__ == "__main__":
    main()