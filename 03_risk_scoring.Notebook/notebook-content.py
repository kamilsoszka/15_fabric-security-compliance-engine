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

from pyspark.sql import functions as F
from datetime import datetime

# Lista tabel z katalogu Sparka (bez tabel audytowych)
audit_tables = {"inventory", "scan_results", "risk_scores", "unlabeled_items", "remediation_plan"}
tables = [r.tableName for r in spark.sql("SHOW TABLES").collect() if r.tableName not in audit_tables]
print(f"Tabele do oceny ({len(tables)}): {tables}")

inv = spark.createDataFrame(
    [(t,) for t in tables],
    "display_name string"
).withColumn("item_type", F.lit("Table"))

scans = spark.table("scan_results")

pii_per_table = scans.groupBy("table_name").agg(
    F.count("*").alias("pii_hits"),
    F.countDistinct("pii_type").alias("pii_types"),
    F.countDistinct("column_name").alias("pii_columns"),
)

risk = (
    inv.join(pii_per_table, inv["display_name"] == pii_per_table["table_name"], "left")
       .fillna({"pii_hits": 0, "pii_types": 0, "pii_columns": 0})
       .withColumn(
           "risk_score",
           F.when(F.col("pii_hits") == 0, F.lit(0))
            .otherwise(F.least(F.lit(100),
                F.col("pii_hits") * 2 + F.col("pii_types") * 10 + F.col("pii_columns") * 5))
       )
       .withColumn("scored_at", F.lit(datetime.utcnow()))
       .select("display_name", "item_type", "pii_hits", "pii_types", "pii_columns", "risk_score", "scored_at")
)

risk.write.mode("overwrite").format("delta").saveAsTable("risk_scores")
print(f"Saved {risk.count()} tables with risk score")

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }

# CELL ********************

display(spark.sql("""
    SELECT display_name, pii_hits, pii_types, pii_columns, risk_score
    FROM risk_scores
    ORDER BY risk_score DESC
"""))

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }
