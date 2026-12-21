# Fabric notebook source

# METADATA ********************

# META {
# META   "kernel_info": {
# META     "name": "synapse_pyspark"
# META   },
# META   "dependencies": {
# META     "lakehouse": {
# META       "default_lakehouse": "3ad8dd8d-5d1c-466a-af83-1f6035f9d573",
# META       "default_lakehouse_name": "lh_security_audit",
# META       "default_lakehouse_workspace_id": "e045da94-0036-456b-9036-8021399f2e8e",
# META       "known_lakehouses": [
# META         {
# META           "id": "3ad8dd8d-5d1c-466a-af83-1f6035f9d573"
# META         }
# META       ]
# META     }
# META   }
# META }

# CELL ********************

import json, notebookutils
from datetime import datetime

def table_rows(name):
    try:
        return [r.asDict() for r in spark.table(name).collect()]
    except Exception:
        return []

def status(name):
    try:
        return "PASS" if spark.table(name).count() > 0 else "FAIL"
    except Exception:
        return "FAIL"

evidence = {
    "generated_at": datetime.utcnow().isoformat(),
    "workspace_id": notebookutils.runtime.context["currentWorkspaceId"],
    "controls": [
        {
            "control": "Sensitive data discovered and classified",
            "evidence_table": "scan_results",
            "evidence": table_rows("scan_results"),
            "status": status("scan_results"),
        },
        {
            "control": "Tables with PII have risk score",
            "evidence_table": "risk_scores",
            "evidence": table_rows("risk_scores"),
            "status": status("risk_scores"),
        },
        {
            "control": "Remediation plan exists for gaps",
            "evidence_table": "remediation_plan",
            "evidence": table_rows("remediation_plan"),
            "status": status("remediation_plan"),
        },
        {
            "control": "OneLake RLS role configured (manual verification)",
            "evidence_table": "manual",
            "evidence": [{"role": "Analyst_InventoryOnly", "table": "dbo.inventory", "filter": "item_type = 'Table'"}],
            "status": "PASS",
        },
    ],
}

content = json.dumps(evidence, indent=2, default=str)
notebookutils.fs.put("Files/evidence_pack.json", content, overwrite=True)
print("Saved: Files/evidence_pack.json")
print(json.dumps([{"control": c["control"], "status": c["status"]} for c in evidence["controls"]], indent=2))

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }
