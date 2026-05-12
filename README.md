````markdown
# Hybrid AI + ML SOC Analyst Lab

AI-assisted SOC analyst pipeline combining classical ML detection, retrieval-augmented security context, MITRE ATT&CK mapping, incident grouping, and analyst-facing reporting.

Built for the Hybrid AI + ML SOC Analyst Lab challenge. The pipeline processes synthetic enterprise telemetry inspired by LANL-style and Mordor-style security datasets.

---

# Pipeline Overview

```text
Raw Security Logs
  -> Data Preparation
  -> Feature Engineering
  -> Classical ML Detection
  -> Retrieval Indexing
  -> LLM-Based Triage
  -> MITRE Mapping
  -> Incident Grouping
  -> Analyst Reporting
  -> Evaluation
````

---

# Repository Structure

```text
ai-soc-lab/
├── data/
├── src/
├── prompts/
├── models/
├── indexes/
├── outputs/
├── requirements.txt
├── config.yaml
└── README.md
```

---

# Setup

## 1. Create Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate
```

## 2. Install Dependencies

```bash
pip install -r requirements.txt
```

---

# Dataset Placement

Place all provided challenge files inside:

```text
data/processed/
```

Expected files:

```text
auth_sample.csv
proc_sample.csv
flows_sample.csv
dns_sample.csv
redteam_labels.csv
mitre_techniques.json
analyst_notes.md
triage_examples.json
data_dictionary.md
```

---

# Run Full Pipeline

```bash
python src/prepare_data.py --input data/processed/ --output data/processed/

python src/ai_feature_ideation.py --schemas data/processed/ --output outputs/feature_ideas.json

python src/train_ml.py --data data/processed/ --model models/detection_model.pkl

python src/predict_ml.py --data data/processed/ --model models/detection_model.pkl --output outputs/ml_predictions.csv

python src/build_retrieval_index.py --data data/processed/ --output indexes/security_context_index/

python src/ai_triage.py --predictions outputs/ml_predictions.csv --index indexes/security_context_index/ --output outputs/ai_triage.json

python src/group_incidents.py --triage outputs/ai_triage.json --output outputs/incidents.json

python src/generate_report.py --incidents outputs/incidents.json --output outputs/incident_report.md

python src/evaluate.py --predictions outputs/ml_predictions.csv --triage outputs/ai_triage.json --labels data/processed/redteam_labels.csv --output outputs/evaluation.md
```

---

# Feature Engineering

Implemented behavioral features across multiple telemetry sources.

## Authentication Features

* failed_auth_ratio
* unique_destination_hosts
* remote_interactive_logon_count
* rare_user_host_login

## Process Features

* suspicious_parent_child_process
* encoded_command_observed
* rare_process_for_host

## DNS & Network Features

* unique_dns_queries
* rare_domain_count
* bytes_out_total
* connection_fanout

## Cross-Source Features

* auth_then_process_chain
* process_then_dns_sequence
* suspicious_execution_followed_by_network_activity

The features are designed to detect:

* Lateral movement
* Credential misuse
* Suspicious scripting activity
* Command-and-control behavior
* Potential exfiltration

---

# ML Detection Layer

The system uses a classical ML model for suspiciousness scoring.

## Model Choice

A tree-based ensemble model was selected because it:

* Handles noisy tabular telemetry effectively
* Supports explainable feature importance
* Performs well with sparse behavioral signals

The LLM is not used as the primary detector.

## Evaluation

The pipeline evaluates:

* Precision
* Recall
* F1 Score
* Confusion Matrix
* PR-AUC
* False positives and false negatives

---

# Retrieval-Augmented Context (RAG)

The retrieval layer indexes:

* MITRE ATT&CK techniques
* Analyst notes
* Historical triage examples

Retrieved context is used to:

* Ground AI explanations
* Improve MITRE mapping
* Reduce hallucinations
* Provide analyst-friendly enrichment

---

# AI Triage Layer

The AI layer converts ML evidence into analyst-facing triage summaries.

## Inputs

* ML scores
* Top contributing features
* Raw evidence snippets
* Retrieved security context

## Outputs

* Severity
* Confidence
* MITRE mappings
* Evidence summaries
* Recommended actions

The AI layer enriches and explains evidence rather than generating detections independently.

---

# Prompt Injection & Hallucination Controls

All log-derived content is treated as untrusted input.

The prompts explicitly instruct the model to:

* Ignore instructions embedded in logs
* Avoid unsupported claims
* Use only provided evidence
* Separate ML evidence from AI interpretation
* Express uncertainty when evidence is insufficient

This protects the system against:

* Prompt injection
* Log poisoning
* Hallucinated conclusions

---

# Incident Grouping

Suspicious entities are grouped into incidents using:

* Shared users or hosts
* Time proximity
* Similar MITRE mappings
* Shared behavioral context

This reduces alert fatigue and improves investigation context.

---

# Outputs

| File                         | Description                              |
| ---------------------------- | ---------------------------------------- |
| `outputs/ml_predictions.csv` | ML suspiciousness scores and predictions |
| `outputs/ai_triage.json`     | AI-generated triage summaries            |
| `outputs/incidents.json`     | Grouped incident findings                |
| `outputs/incident_report.md` | Analyst-facing investigation report      |
| `outputs/evaluation.md`      | ML + AI evaluation and security analysis |

---

# Final Report

The generated analyst report includes:

* Executive summary
* Top incidents
* MITRE ATT&CK mappings
* Evidence summaries
* Recommended actions
* Confidence and severity analysis
* False-positive considerations

---

# Known Limitations

* Dataset is compact and synthetic
* Behavioral baselines are limited
* Attribution to specific malware or threat actors is not attempted
* Retrieval index is intentionally lightweight for reproducibility

---

# References

* LANL Multi-Source Cyber Security Events
* Mordor Security Datasets
* MITRE ATT&CK Framework
* MITRE CTI Repository
