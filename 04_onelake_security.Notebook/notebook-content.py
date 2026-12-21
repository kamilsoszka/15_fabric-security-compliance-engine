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

import requests, notebookutils

WORKSPACE_ID = notebookutils.runtime.context["currentWorkspaceId"]
token = notebookutils.credentials.getToken("pbi")
headers = {"Authorization": f"Bearer {token}"}

items = requests.get(
    f"https://api.fabric.microsoft.com/v1/workspaces/{WORKSPACE_ID}/items",
    headers=headers
).json()["value"]

labeled = [i for i in items if i.get("sensitivityLabelId")]
unlabeled = [i for i in items if not i.get("sensitivityLabelId")]

print(f"With label: {len(labeled)} / {len(items)}")
for i in unlabeled:
    print(f"  - {i['type']:20s} | {i['displayName']}")


# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }

# CELL ********************

from pyspark.sql import Row
from pyspark.sql.types import StructType, StructField, StringType, TimestampType
from datetime import datetime

UNLABELED_SCHEMA = StructType([
    StructField("item_id", StringType()),
    StructField("display_name", StringType()),
    StructField("item_type", StringType()),
    StructField("issue_type", StringType()),
    StructField("detected_at", TimestampType()),
])

rows = [Row(
    item_id=i["id"],
    display_name=i["displayName"],
    item_type=i["type"],
    issue_type="missing_sensitivity_label",
    detected_at=datetime.utcnow(),
) for i in unlabeled]

df = spark.createDataFrame(rows, schema=UNLABELED_SCHEMA) if rows else spark.createDataFrame([], schema=UNLABELED_SCHEMA)
df.write.mode("overwrite").format("delta").saveAsTable("unlabeled_items")
print(f"Saved {df.count()} unlabeled items")

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }

# CELL ********************

import requests, notebookutils, json

WORKSPACE_ID = notebookutils.runtime.context["currentWorkspaceId"]
token = notebookutils.credentials.getToken("pbi")
headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

items = requests.get(
    f"https://api.fabric.microsoft.com/v1/workspaces/{WORKSPACE_ID}/items",
    headers=headers
).json()["value"]
LAKEHOUSE_ID = next(i["id"] for i in items if i["displayName"] == "lh_security_audit")

role_payload = {
    "value": [
        {
            "name": "Analyst_InventoryOnly",
            "decisionRules": [
                {
                    "effect": "Permit",
                    "permission": [
                        {"attributeName": "Path", "attributeValueIncludedIn": ["*"]},
                        {"attributeName": "Action", "attributeValueIncludedIn": ["Read"]}
                    ],
                    "constraints": {
                        "rows": [
                            {
                                "tablePath": "/Tables/dbo/inventory",
                                "value": "SELECT * FROM dbo.inventory WHERE item_type = 'Table'"
                            }
                        ]
                    }
                }
            ],
            "members": {
                "entraMembers": []
            }
        }
    ]
}

r = requests.put(
    f"https://api.fabric.microsoft.com/v1/workspaces/{WORKSPACE_ID}/items/{LAKEHOUSE_ID}/dataAccessRoles",
    headers=headers,
    data=json.dumps(role_payload)
)
print(r.status_code)
print(r.text[:500])

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }
