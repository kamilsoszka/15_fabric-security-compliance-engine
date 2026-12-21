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

# Komórka 1 — konfiguracja
import notebookutils

WORKSPACE_ID = notebookutils.runtime.context["currentWorkspaceId"]
print(f"Workspace ID: {WORKSPACE_ID}")


# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }

# CELL ********************

# Komórka 2 — pobierz listę elementów workspace'u przez Fabric REST API
import requests, json
import notebookutils

token = notebookutils.credentials.getToken("pbi")
headers = {"Authorization": f"Bearer {token}"}

url = f"https://api.fabric.microsoft.com/v1/workspaces/{WORKSPACE_ID}/items"
resp = requests.get(url, headers=headers)
resp.raise_for_status()
items = resp.json()["value"]

print(f"Znaleziono {len(items)} elementów:")
for it in items:
    print(f"  - {it['type']:20s} | {it['displayName']}")

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }

# CELL ********************

# Komórka 3 — zapisz inwentarz do tabeli w lh_security_audit
from pyspark.sql import Row
from datetime import datetime

rows = [
    Row(
        item_id=it["id"],
        display_name=it["displayName"],
        item_type=it["type"],
        workspace_id=WORKSPACE_ID,
        scanned_at=datetime.utcnow(),
    )
    for it in items
]

df = spark.createDataFrame(rows)
df.write.mode("overwrite").format("delta").saveAsTable("inventory")
print(f"Zapisano {df.count()} wierszy do tabeli inventory")

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }

# CELL ********************

# Komórka 4 — sprawdź, co jest w tabeli
display(spark.sql("SELECT item_type, COUNT(*) AS cnt FROM inventory GROUP BY item_type"))

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }
