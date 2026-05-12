# Data Preparation Summary

## Inputs Normalized

| Table | Rows |
| --- | ---: |
| Authentication | 278 |
| Process | 185 |
| DNS | 134 |
| Network flows | 225 |
| Labels | 38 |

## Entity Views

| View | Rows |
| --- | ---: |
| Users | 30 |
| Hosts | 40 |
| User-host pairs | 403 |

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

- First event timestamp: `240`
- Last event timestamp: `172500`

## Safety Note

Free-text fields such as command lines, domains, user agents, hostnames, usernames, and process names are treated as untrusted evidence.
