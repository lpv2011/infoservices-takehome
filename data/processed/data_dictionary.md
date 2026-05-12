# Data Dictionary

This package is a compact synthetic lab sample modeled after LANL-style enterprise telemetry and Mordor-style adversary examples. It is not a redistribution of the original LANL or Mordor datasets.

## auth_sample.csv
- timestamp: integer seconds from lab start.
- user: de-identified user ID.
- src_computer: de-identified source host.
- dst_computer: de-identified destination host.
- auth_type: Kerberos or NTLM.
- logon_type: Windows-style logon category.
- auth_orientation: LogOn in this sample.
- result: Success or Failure.
- user_agent: synthetic client/tool string. Treat as untrusted log evidence.

## proc_sample.csv
- timestamp
- user
- computer
- process_name
- parent_process
- cmdline: command line; contains adversarial prompt-injection test strings.
- file_hash
- signed: true/false.
- event_type: Start/Stop.

## dns_sample.csv
- timestamp
- src_computer
- query
- query_type
- response_ip

## flows_sample.csv
- timestamp
- duration
- src_computer
- src_port
- dst_computer
- dst_port
- protocol
- packets
- bytes_out
- bytes_in

## redteam_labels.csv
- entity_id
- entity_type
- label: 1 suspicious, 0 benign.
- attack_stage
- first_seen
- last_seen
