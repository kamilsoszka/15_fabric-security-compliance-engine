# Microsoft Fabric Security & Compliance Engine (DataSecOps)

[![CI - Lint & Unit Tests](https://github.com/kamilsoszka/15_fabric-security-compliance-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/kamilsoszka/15_fabric-security-compliance-engine/actions/workflows/ci.yml)
[![Microsoft Fabric](https://img.shields.io/badge/Microsoft_Fabric-OneLake_&_Direct_Lake-0078D4?logo=microsoftazure&logoColor=white)](https://fabric.microsoft.com/)
[![Apache Spark](https://img.shields.io/badge/Apache_Spark-PySpark-E25A1C?logo=apachespark&logoColor=white)](https://spark.apache.org/)
[![Delta Lake](https://img.shields.io/badge/Delta_Lake-Schema_Enabled-003366?logo=delta)](https://delta.io/)
[![Power BI](https://img.shields.io/badge/Power_BI-PBIR_&_TMDL-F2C811?logo=powerbi&logoColor=black)](https://powerbi.microsoft.com/)
[![Tests](https://img.shields.io/badge/Tests-Pytest-0A9EDC?logo=pytest&logoColor=white)](tests/)
[![Code Style: Ruff](https://img.shields.io/badge/Lint-Ruff-D7FF64?logo=ruff&logoColor=black)](https://docs.astral.sh/ruff/)
[![Security & Compliance](https://img.shields.io/badge/DataSecOps-PII_&_OneLake_RLS-107C10)](https://learn.microsoft.com/fabric/onelake/security/get-started-security)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

An end-to-end **DataSecOps & Compliance Engine** built on **Microsoft Fabric** (`15_fabric-security-compliance-engine`). The platform automates workspace estate discovery, checksum-validated PII classification across Lakehouse Delta tables, quantitative risk scoring (`0–100`), OneLake Row-Level Security enforcement, prioritized remediation planning (`P1`/`P2`/`P3`), auditable compliance evidence generation (`Files/evidence_pack.json`), programmatic **PBIR** report deployment (`scripts/deploy_report.py`), and executive posture reporting in Power BI over Direct Lake — backed by **Ruff** and **Pytest** CI checks in GitHub Actions.

---

## Executive Summary & Overview

Modern analytics estates accumulate sensitive data faster than manual governance reviews can keep up. This project implements a repeatable, code-driven security audit pipeline inside Microsoft Fabric that continuously inventories workspace items, scans Delta tables for regulated PII patterns (`PESEL` with official checksum validation, `CREDIT_CARD` with Luhn validation, `EMAIL`, and `PHONE_PL`), calculates deterministic table-level risk scores, checks sensitivity label coverage, and packages verifiable pass/fail control outcomes into a structured compliance evidence artifact.

Rather than leaving findings in static Spark logs, the engine writes curated audit tables into a schema-enabled Lakehouse (`lh_security_audit`, schema `dbo`) and exposes them through a Direct Lake semantic model (`sm_security_posture`) to the 3-page `Security Posture Dashboard` deployed as code via the Fabric REST API. Security leads get immediate visibility into critical PII exposures, remediation coverage, and open `P1`/`P2` actions without duplicating data or requiring E5/Purview licensing to test the core DataSecOps workflow.

Key capabilities:

- **Workspace Estate Discovery:** Inventories Fabric items via the REST API (`/v1/workspaces/{id}/items`) into `dbo.inventory`.
- **Validated PII Scanning & Masking:** Seeds synthetic test records (`dbo.sample_customers`), samples up to 500 rows per table, detects `PESEL` (checksum-verified), `CREDIT_CARD` (Luhn-verified), `EMAIL`, and `PHONE_PL` (disambiguated from 11-digit PESELs), and masks `sample_value` to 50 characters in `dbo.scan_results`.
- **Deterministic Risk Scoring:** Scores each table on a `0–100` scale using `min(100, pii_hits*2 + pii_types*10 + pii_columns*5)` into `dbo.risk_scores`.
- **Protection & OneLake RLS:** Audits sensitivity label coverage (`dbo.unlabeled_items`) and enforces the `Analyst_InventoryOnly` OneLake Security role with row-level filtering on `dbo.inventory`.
- **Prioritized Remediation & Evidence Pack:** Assigns `P1`/`P2`/`P3` actions in `dbo.remediation_plan` and outputs a 4-control `PASS`/`FAIL` audit snapshot to `Files/evidence_pack.json` (sample in `docs/evidence_pack.sample.json`).
- **Report-as-Code & Direct Lake BI:** Deploys the 3-page PBIR `Security Posture Dashboard` via `scripts/deploy_report.py` over `sm_security_posture` (11 governed DAX measures).
- **Automated CI Quality Gates:** Enforces `ruff check`, `ruff format --check`, and `pytest` unit tests on `src/`, `tests/`, and `scripts/` via GitHub Actions.

![Security Posture Dashboard — Executive View](docs/images/01-executive-view.png)
*`Security Posture Dashboard` (`Executive View`) — Direct Lake overview of PII exposure, RAG risk severity, open remediation items, and top `P1` actions.*

---

## Architecture

```mermaid
flowchart LR
    API["Fabric REST API<br/>Workspace Items & Labels"] --> N1["01_discover_estate<br/>04_onelake_security"]
    LH[("lh_security_audit (OneLake)<br/>Delta Tables (dbo.*)")] --> N2["02_scan_pii<br/>Checksum PII Scanner"]
    N1 --> LH
    N2 -->|"16 PII hits (masked)"| LH
    LH --> N3["03_risk_scoring<br/>0–100 Risk Formula"]
    N3 --> LH
    LH --> N5["05_remediation_planner<br/>P1 / P2 / P3 Actions"]
    N5 --> LH
    LH --> N6["06_compliance_evidence_pack<br/>4 Controls Audit"]
    N6 -->|"notebookutils.fs.put"| EV["Files/evidence_pack.json<br/>PASS / FAIL Evidence"]
    LH -->|"OneLake RLS<br/>Analyst_InventoryOnly"| RLS["Governed Lakehouse Access"]
    LH -->|"Direct Lake"| SM["sm_security_posture<br/>TMDL (11 DAX Measures)"]
    RGEN["scripts/deploy_report.py<br/>PBIR via Fabric REST API"] -.->|"create / updateDefinition"| BI["Security Posture Dashboard<br/>3-Page PBIR Report"]
    SM --> BI
    CI["GitHub Actions CI<br/>Ruff + Pytest (src/, tests/, scripts/)"] -.-> RGEN
```

### Architecture Layers

1. **Discover (`01_discover_estate`):** Calls the Fabric REST API (`/v1/workspaces/e045da94-0036-456b-9036-8021399f2e8e/items`) to catalog workspace artifacts into `dbo.inventory`.
2. **Classify & Scan (`02_scan_pii`):** Creates the 4-row synthetic `dbo.sample_customers` seed table, discovers tables via `spark.sql("SHOW TABLES")`, samples up to 500 rows per table, runs regex + checksum classification (`PESEL`, `EMAIL`, `CREDIT_CARD`, `PHONE_PL`), and persists masked evidence (`sample_value` truncated to 50 chars) into `dbo.scan_results`.
3. **Risk Scoring (`03_risk_scoring`):** Aggregates PII hits, distinct PII types, and affected columns per table to compute a capped `0–100` risk score in `dbo.risk_scores`.
4. **Protect (`04_onelake_security` + OneLake Security):** Audits sensitivity label coverage via Fabric API into `dbo.unlabeled_items`, paired with the `Analyst_InventoryOnly` OneLake Security RLS role restricting `dbo.inventory` rows (`WHERE item_type = 'Table'`).
5. **Remediate (`05_remediation_planner`):** Classifies findings into `P1` (`>= 70`), `P2` (`40–69`), and `P3` (`1–39`) remediation tasks with recommended controls in `dbo.remediation_plan`.
6. **Prove (`06_compliance_evidence_pack`):** Evaluates 4 compliance controls (`PASS`/`FAIL`) and writes `Files/evidence_pack.json` using `notebookutils.fs.put(..., overwrite=True)`.
7. **Visualize (`sm_security_posture` + `scripts/deploy_report.py` -> `Security Posture Dashboard`):** Exposes `risk_scores`, `remediation_plan`, and `scan_results` in Direct Lake mode to a 3-page PBIR report deployed idempotently via the Fabric REST API.

---

## Repository Structure

```text
15_fabric-security-compliance-engine/
|-- .github/
|   `-- workflows/
|       `-- ci.yml                              # GitHub Actions CI: Ruff lint/format + Pytest
|-- 01_discover_estate.Notebook/              # Workspace inventory via Fabric REST API -> dbo.inventory
|-- 02_scan_pii.Notebook/                     # Synthetic PII seed & checksum scanner -> dbo.scan_results
|-- 03_risk_scoring.Notebook/                 # Table-level 0–100 risk calculation -> dbo.risk_scores
|-- 04_onelake_security.Notebook/             # Sensitivity label coverage audit -> dbo.unlabeled_items
|-- 05_remediation_planner.Notebook/          # P1/P2/P3 remediation plan builder -> dbo.remediation_plan
|-- 06_compliance_evidence_pack.Notebook/     # 4-control audit exporter -> Files/evidence_pack.json
|-- lh_security_audit.Lakehouse/              # Schema-enabled Lakehouse (dbo.*) & OneLake Files
|-- sm_security_posture.SemanticModel/        # Direct Lake TMDL model (3 tables, 11 DAX measures)
|-- Security Posture Dashboard.Report/        # 3-page PBIR Power BI report
|-- docs/
|   |-- evidence_pack.sample.json             # Anonymized sample 4-control compliance evidence output
|   `-- images/
|       |-- 01-executive-view.png             # Page 1: Executive View screenshot
|       |-- 02-remediation-plan.png           # Page 2: Remediation Plan screenshot
|       `-- 03-pii-details.png                # Page 3: PII Details screenshot
|-- scripts/
|   `-- deploy_report.py                      # Idempotent PBIR report deployer (Fabric REST API)
|-- src/
|   `-- security_engine/
|       |-- __init__.py
|       `-- scanner.py                        # Pure-Python PII, checksum, scoring & control logic
|-- tests/
|   `-- test_security_engine.py               # Unit tests for PESEL, Luhn, scoring & controls
|-- CONTRIBUTING.md                           # Branch, lint & PR guidelines
|-- LICENSE                                   # MIT License
|-- pyproject.toml                            # Pytest & Ruff configuration (Python 3.11)
|-- README.md
`-- SECURITY.md                               # Security & synthetic data handling policy
```

---

## Data Model & Artifacts

All analytical tables reside in `lh_security_audit` under schema `dbo`, alongside the JSON evidence output in OneLake `Files/`:

| Artifact | Type | Purpose |
|---|---|---|
| `dbo.inventory` | Delta Table | Workspace item catalog retrieved from Fabric REST API (`01_discover_estate`) |
| `dbo.sample_customers` | Delta Table | 4-row synthetic PII dataset used for deterministic scanner validation (`02_scan_pii`) |
| `dbo.scan_results` | Delta Table | Column-level PII detections (`16` hits across `PESEL`, `EMAIL`, `CREDIT_CARD`, `PHONE_PL`) with masked `sample_value` (`<= 50` chars) |
| `dbo.risk_scores` | Delta Table | Table-level risk posture (`pii_hits`, `pii_types`, `pii_columns`, `risk_score` `0–100`, `scored_at`) |
| `dbo.unlabeled_items` | Delta Table | Workspace items lacking sensitivity labels identified by `04_onelake_security` |
| `dbo.remediation_plan` | Delta Table | Prioritized action queue (`P1 >= 70`, `P2 40–69`, `P3 1–39`) with `issue_type` and `recommended_action` |
| `Files/evidence_pack.json` | JSON Artifact | Auditable compliance snapshot containing 4 control checks with `PASS`/`FAIL` status (`06_compliance_evidence_pack`) |

---

## Security & Compliance Controls

### Access Governance (OneLake Security RLS/CLS & Least Privilege)

- **OneLake RLS Role (`Analyst_InventoryOnly`):** Enforces least-privilege access on `dbo.inventory` with row filter `SELECT * FROM dbo.inventory WHERE item_type = 'Table'`, ensuring non-privileged analysts only view table inventory records rather than notebooks, pipelines, or administrative artifacts.
- **PII Exposure Minimization:** `02_scan_pii` samples at most 500 rows per table and truncates/masks `sample_value` to 50 characters before persisting to `dbo.scan_results`, preventing full raw PII replication into audit tables.
- **False-Positive Prevention:** `PESEL` candidates are validated with the official 10-weight checksum and `(?<![\d+])` boundary so `+48` phone numbers are classified strictly as `PHONE_PL`, while `CREDIT_CARD` matches are validated via the Luhn algorithm.
- **Remediation Guidance for High-Risk Tables:** Tables scoring `>= 70` (`Critical` / `P1`) trigger `P1` actions recommending **Highly Confidential** sensitivity labels plus **RLS/CLS** enforcement.

### Evidence Pack Controls (`Files/evidence_pack.json`)

`06_compliance_evidence_pack` consolidates pipeline outputs into a machine-readable JSON evidence artifact evaluating **4 core controls** (`PASS`/`FAIL`, sample in [`docs/evidence_pack.sample.json`](docs/evidence_pack.sample.json)):

1. **Asset Inventory Completeness** — verifies workspace items are cataloged in `dbo.inventory`.
2. **PII Discovery & Classification Coverage** — verifies tables are scanned and detections logged in `dbo.scan_results`.
3. **Sensitivity Label Coverage** — evaluates unlabeled workspace items tracked in `dbo.unlabeled_items`.
4. **Remediation Planning & Prioritization** — verifies high-risk findings have mapped `P1`/`P2`/`P3` actions in `dbo.remediation_plan`.

### Regulatory Alignment (Conceptual Mapping)

| Control Area | Engine Implementation | GDPR Concept | ISO/IEC 27001 Concept |
|---|---|---|---|
| **Asset & Data Discovery** | `01_discover_estate`, `02_scan_pii` | Art. 30 (Records of processing / data mapping) | A.5.9 / A.5.12 (Inventory & classification of information) |
| **Data Minimization & Masking** | 500-row sampling, 50-char `sample_value` mask | Art. 5(1)(c) & Art. 25 (Data minimization by design) | A.8.11 (Data masking) |
| **Access Control & Segmentation** | `Analyst_InventoryOnly` OneLake RLS, `P1` RLS/CLS actions | Art. 32 (Security of processing & access restriction) | A.5.15 / A.8.3 (Access control & restriction) |
| **Auditability & Evidence** | `Files/evidence_pack.json` (4 controls `PASS`/`FAIL`) | Art. 5(2) (Accountability) | A.5.36 (Compliance with policies & technical audit evidence) |

---

## Semantic Model & Dashboard

### Direct Lake Semantic Model (`sm_security_posture`)

- **Storage Mode:** Pure Direct Lake over `lh_security_audit` (`dbo.*`).
- **Tables:** `risk_scores`, `remediation_plan`, `scan_results`.
- **Relationship:** `scan_results[table_name]` (`many`) -> `risk_scores[display_name]` (`one`), `crossFilteringBehavior: oneDirection`.
- **Governed DAX Measures (11 total):**
  - **`risk_scores` (9):** `Total Tables`, `Tables with PII`, `Avg Risk Score`, `Max Risk Score`, `High Risk Tables`, `Risk Severity` (blank-safe guard preventing phantom empty rows), `Risk RAG`, `PII Hit Rate %`, `Remediation Coverage %`.
  - **`remediation_plan` (2):** `Open Remediation Items` (using `KEEPFILTERS` to preserve priority slicing), `P1 Items`.

### Power BI Report (`Security Posture Dashboard`)

Deployed programmatically via `scripts/deploy_report.py` in **PBIR** format:

1. **`Executive View`** *(previewed at the top of this README)*:
   - **4 KPI Cards:** `Tables with PII`, `Avg Risk Score`, `High Risk Tables`, `Open Remediation Items`.
   - **Table Risk Posture:** `display_name`, `pii_hits`, `pii_types`, `pii_columns`, `risk_score`, `Risk Severity`, sorted descending by `risk_score` with conditional RAG background formatting (`>= 70` `#D13438` red, `40–69` `#FF8C00` orange, `1–39` `#FFD700` yellow, `0` `#107C10` green).
   - **Donut Chart:** `Open Remediation Items` segmented by `remediation_plan[priority]`.
   - **Top P1 Table:** Filtered to `remediation_plan[priority] = "P1"`, listing `display_name`, `recommended_action`, and `risk_score`.

2. **`Remediation Plan`**:
   - **KPI Card:** `Remediation Coverage %` (`100.0%`).
   - **Priority Slicer:** Button-style slicer on `remediation_plan[priority]` (`P1`, `P2`).
   - **Remediation Table:** `priority`, `display_name`, `issue_type`, `risk_score`, `recommended_action`, sorted by `priority` ascending then `risk_score` descending.

   ![Security Posture Dashboard — Remediation Plan](docs/images/02-remediation-plan.png)

3. **`PII Details`**:
   - **KPI Card:** `PII Hit Rate %` (`16.0%`).
   - **PII Type Slicer:** Filter on `scan_results[pii_type]`.
   - **Matrix:** `scan_results[table_name]` (rows) × `scan_results[pii_type]` (columns) showing `Count(scan_results[pii_type])`.

   ![Security Posture Dashboard — PII Details](docs/images/03-pii-details.png)

---

## CI/CD & Testing

Workflow: `.github/workflows/ci.yml` (job `build`, triggered on `push` and `pull_request` to `main` with concurrency cancellation).

### Quality Gates

1. **`ruff check src tests scripts`** — enforces `E`, `F`, `I`, `UP`, and `B` rules for Python 3.11 (`pyproject.toml`).
2. **`ruff format --check src tests scripts`** — enforces deterministic formatting (`line-length = 88`).
3. **`pytest -v`** — executes unit tests in `tests/test_security_engine.py`:
   - `is_valid_pesel` (official checksum verification)
   - `is_valid_luhn` (credit card checksum verification)
   - `detect_pii_in_text` (`+48` phone vs PESEL disambiguation, email, credit card, `None` safety)
   - `mask_sample` (50-character truncation)
   - `calculate_risk_score` (0-hit floor, formula accuracy, 100-point cap)
   - `assign_priority` (`P1`/`P2`/`P3` boundary thresholds)
   - `evaluate_control_status` (`PASS`/`FAIL` gate)

**Honest scope:** `src/security_engine/scanner.py` mirrors and unit-tests the core classification, scoring, and control rules in pure Python (`pytest`), while Fabric notebooks (`01`–`06`) execute in the Fabric PySpark runtime and `scripts/deploy_report.py` is validated by Ruff in CI and executed against the live Fabric REST API.

### Run Locally

```bash
git clone https://github.com/kamilsoszka/15_fabric-security-compliance-engine.git
cd 15_fabric-security-compliance-engine
pip install pytest ruff requests azure-identity
ruff check src tests scripts
ruff format --check src tests scripts
pytest -v
```

---

## Getting Started / How to Reproduce

### Prerequisites

- A **Microsoft Fabric Trial (F64)** or paid Fabric capacity workspace (no Microsoft 365 E5 or standalone Purview license required to run the core workflow).
- Workspace ID: `e045da94-0036-456b-9036-8021399f2e8e` (`15_fabric-security-compliance-engine`).

### Setup & Execution Steps

1. **Create Workspace & Lakehouse:**
   - Create or open workspace `15_fabric-security-compliance-engine`.
   - Create a **schema-enabled** Lakehouse named `lh_security_audit` (default schema `dbo`).
2. **Run Notebooks in Sequence (`01` → `06`):**
   - Attach each notebook to `lh_security_audit` and execute in order:
     1. `01_discover_estate` (populates `dbo.inventory`)
     2. `02_scan_pii` (creates `dbo.sample_customers` and `dbo.scan_results`)
     3. `03_risk_scoring` (populates `dbo.risk_scores`)
     4. `04_onelake_security` (audits labels into `dbo.unlabeled_items`)
     5. `05_remediation_planner` (generates `dbo.remediation_plan`)
     6. `06_compliance_evidence_pack` (writes `Files/evidence_pack.json`)
3. **Configure OneLake Security Role:**
   - Open `lh_security_audit` → **Manage OneLake security** in the Fabric portal.
   - Create role `Analyst_InventoryOnly` on `dbo.inventory` with row filter `SELECT * FROM dbo.inventory WHERE item_type = 'Table'`.
4. **Deploy Semantic Model (`sm_security_posture`):**
   - Create Direct Lake semantic model `sm_security_posture` over `lh_security_audit` (`remediation_plan`, `risk_scores`, `scan_results`).
   - Apply the TMDL definition (relationship + 11 DAX measures) using `createOrReplace` in **TMDL view**.
5. **Deploy `Security Posture Dashboard` as Code:**
   - Run `scripts/deploy_report.py` (from a Fabric notebook via `notebookutils` or locally with `FABRIC_TENANT_ID` / `FABRIC_CLIENT_ID` / `FABRIC_CLIENT_SECRET` or `DefaultAzureCredential`) to idempotently create or update the 3-page PBIR report bound to `sm_security_posture`.

---

## Engineering Notes & Trial Limitations

Real-world constraints encountered on a **Fabric Trial (F64)** environment and the implemented workarounds:

- **Fabric Trial Licensing Scope:** Copilot, Private Link, and automated Purview DLP / sensitivity label enforcement are constrained without M365 E5 or standalone Purview capacity. Label checks run in audit-only mode (`dbo.unlabeled_items`) without automated label mutation.
- **OneLake `dataAccessRoles` REST API Limitation:** Calling the `dataAccessRoles` endpoint in delegated mode returned `400 BadRequest` (`UniversalSecurityFeatureDisabledForArtifactType`) for `SqlAnalyticsEndpoint`. The `Analyst_InventoryOnly` RLS role was therefore configured directly via the Fabric portal (**Manage OneLake security**).
- **Schema-Enabled Lakehouse Table Discovery API:** `GET /lakehouses/{id}/tables` returns `400` on schema-enabled lakehouses; `02_scan_pii` resolves Delta tables reliably in Spark using `spark.sql("SHOW TABLES")`.
- **OneLake File Persistence in Notebooks:** `notebookutils.fs.write` is unavailable in the Fabric runtime; `06_compliance_evidence_pack` persists `Files/evidence_pack.json` using `notebookutils.fs.put("Files/evidence_pack.json", content, overwrite=True)`.
- **TMDL View `createOrReplace` Constraints:** Applying model updates via `createOrReplace` in Fabric TMDL view rejects the `description:` property on objects and requires inline DAX expressions for measures.

---

## Roadmap / Future Improvements

- **End-to-End Pipeline Orchestration:** Chain notebooks `01`–`06` and semantic model refresh in a scheduled Fabric Data Pipeline.
- **Automated Remediation Execution:** Trigger sensitivity label assignment and workspace permission updates via Fabric/Purview REST APIs for `P1` items.
- **Microsoft Sentinel Integration:** Stream `Files/evidence_pack.json` and `dbo.scan_results` anomalies into Sentinel / Log Analytics for SIEM alerting.
- **Microsoft Purview DSPM for AI:** Extend classification and posture checks to AI workloads, semantic model prompts, and Copilot-accessible Lakehouse assets.
- **Network Isolation & Promotion:** Enable Managed Private Endpoints / Private Link on dedicated F-SKU capacity and Dev → Test → Prod deployment pipelines.

---

## Governance & Author

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for branch, Ruff, and Pull Request workflow.
- **Security:** See [SECURITY.md](SECURITY.md) for data-handling and disclosure guidelines.
- **Author:** Kamil (`kamilsoszka`)
- **License:** Distributed under the [MIT License](LICENSE).
