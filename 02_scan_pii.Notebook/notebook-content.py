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

from pyspark.sql import Row

sample = [
    Row(customer_id=1, full_name="Jan Kowalski",      email="jan.kowalski@example.com",   pesel="85010112345", phone="+48123456789", credit_card="4532 1234 5678 9010"),
    Row(customer_id=2, full_name="Anna Nowak",        email="anna.nowak@example.org",     pesel="90050567890", phone="+48987654321", credit_card="5425 2334 1111 2222"),
    Row(customer_id=3, full_name="Piotr Zielinski",   email="piotr.z@example.net",        pesel="78121234567", phone="+48501234567", credit_card="4916 3333 4444 5555"),
    Row(customer_id=4, full_name="Maria Wójcik",      email="m.wojcik@example.com",       pesel="92030311111", phone="+48600111222", credit_card="4026 0011 2233 4455"),
]
spark.createDataFrame(sample).write.mode("overwrite").format("delta").saveAsTable("sample_customers")
print("Seed table 'sample_customers' created with 4 rows")

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }

# CELL ********************

from pyspark.sql import Row
from pyspark.sql.types import StructType, StructField, StringType, TimestampType
from datetime import datetime
import re

PII_PATTERNS = {
    "PESEL":       r"\b\d{11}\b",
    "EMAIL":       r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "CREDIT_CARD": r"\b(?:\d[ -]*?){13,16}\b",
    "PHONE_PL":    r"\b(?:\+48[ -]?)?(?:\d[ -]?){9}\b",
}

SCAN_SCHEMA = StructType([
    StructField("table_name",   StringType()),
    StructField("column_name",  StringType()),
    StructField("pii_type",     StringType()),
    StructField("sample_value", StringType()),
    StructField("scanned_at",   TimestampType()),
])

tables = [r.tableName for r in spark.sql("SHOW TABLES").collect()]
print(f"Scanning {len(tables)} tables: {tables}")

def scan_table(table_name: str, sample_rows: int = 500):
    hits = []
    try:
        df = spark.table(table_name).limit(sample_rows)
    except Exception as e:
        print(f"  skip {table_name}: {e}")
        return hits
    for col, dtype in df.dtypes:
        if dtype != "string":
            continue
        for row in df.select(col).collect():
            val = row[0]
            if not val:
                continue
            for pii_type, pattern in PII_PATTERNS.items():
                if re.search(pattern, str(val)):
                    hits.append(Row(
                        table_name=table_name,
                        column_name=col,
                        pii_type=pii_type,
                        sample_value=str(val)[:50],
                        scanned_at=datetime.utcnow(),
                    ))
    return hits

all_hits = []
for t in tables:
    if t == "inventory":
        continue
    all_hits.extend(scan_table(t))

df_hits = (
    spark.createDataFrame(all_hits, schema=SCAN_SCHEMA)
    if all_hits
    else spark.createDataFrame([], schema=SCAN_SCHEMA)
)
df_hits.write.mode("overwrite").format("delta").saveAsTable("scan_results")
print(f"Saved {df_hits.count()} PII hits to scan_results")

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }

# CELL ********************

display(spark.sql("""
    SELECT pii_type, COUNT(*) AS hits, COUNT(DISTINCT table_name) AS tables_affected
    FROM scan_results
    GROUP BY pii_type
    ORDER BY hits DESC
"""))

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }
