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

risk = spark.table("risk_scores")

plan = (
    risk.filter(F.col("risk_score") > 0)
        .withColumn("issue_type", F.lit("PII_exposure"))
        .withColumn("recommended_action", F.lit("Apply Highly Confidential label + RLS/CLS"))
        .withColumn("priority",
            F.when(F.col("risk_score") >= 70, "P1")
             .when(F.col("risk_score") >= 40, "P2")
             .otherwise("P3"))
        .withColumn("planned_at", F.lit(datetime.utcnow()))
        .select("display_name", "issue_type", "risk_score", "priority", "recommended_action", "planned_at")
)

try:
    unlabeled = spark.table("unlabeled_items")
    label_plan = (
        unlabeled.withColumn("risk_score", F.lit(50))
                 .withColumn("priority", F.lit("P2"))
                 .withColumn("recommended_action", F.lit("Assign sensitivity label"))
                 .withColumn("planned_at", F.lit(datetime.utcnow()))
                 .select("display_name", "issue_type", "risk_score", "priority", "recommended_action", "planned_at")
    )
    plan = plan.unionByName(label_plan)
except Exception as e:
    print("Brak unlabeled_items — pomijam:", e)

plan.write.mode("overwrite").format("delta").saveAsTable("remediation_plan")
print(f"Plan entries: {plan.count()}")
display(plan.orderBy("priority", F.col("risk_score").desc()))


# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }
