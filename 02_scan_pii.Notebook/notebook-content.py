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

from datetime import UTC, datetime
import re

from pyspark.sql import Row
from pyspark.sql.types import StringType, StructField, StructType, TimestampType

sample = [
    Row(
        customer_id=1,
        full_name="Jan Kowalski",
        email="jan.kowalski@example.com",
        pesel="85010112345",
        phone="+48123456789",
        credit_card="4532 1234 5678 9014",
    ),
    Row(
        customer_id=2,
        full_name="Anna Nowak",
        email="anna.nowak@example.org",
        pesel="90050567891",
        phone="+48987654321",
        credit_card="5425 2334 1111 2223",
    ),
    Row(
        customer_id=3,
        full_name="Piotr Zielinski",
        email="piotr.z@example.net",
        pesel="78121234567",
        phone="+48501234567",
        credit_card="4916 3333 4444 5556",
    ),
    Row(
        customer_id=4,
        full_name="Maria Wojcik",
        email="m.wojcik@example.com",
        pesel="92030311119",
        phone="+48600111222",
        credit_card="4026 0011 2233 4451",
    ),
]
spark.createDataFrame(sample).write.mode("overwrite").format("delta").saveAsTable(
    "sample_customers"
)


def is_valid_pesel(pesel: str) -> bool:
    if len(pesel) != 11 or not pesel.isdigit():
        return False
    weights = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
    checksum = sum(int(d) * w for d, w in zip(pesel[:10], weights))
    return (10 - (checksum % 10)) % 10 == int(pesel[10])


def is_valid_luhn(number: str) -> bool:
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not (13 <= len(digits) <= 16):
        return False
    total = 0
    for idx, digit in enumerate(reversed(digits)):
        if idx % 2 == 1:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return total % 10 == 0


PII_PATTERNS = {
    "PESEL": re.compile(r"(?<![\d+])\d{11}(?!\d)"),
    "EMAIL": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "CREDIT_CARD": re.compile(r"(?<!\d)(?:\d[ -]?){12,15}\d(?!\d)"),
    "PHONE_PL": re.compile(
        r"(?<!\d)\+48[ -]?(?:\d[ -]?){8}\d(?!\d)|(?<!\d)\d{3}[ -]\d{3}[ -]\d{3}(?!\d)"
    ),
}

SCAN_SCHEMA = StructType(
    [
        StructField("table_name", StringType()),
        StructField("column_name", StringType()),
        StructField("pii_type", StringType()),
        StructField("sample_value", StringType()),
        StructField("scanned_at", TimestampType()),
    ]
)

audit_tables = {
    "inventory",
    "scan_results",
    "risk_scores",
    "unlabeled_items",
    "remediation_plan",
}
tables = [
    r.tableName
    for r in spark.sql("SHOW TABLES").collect()
    if r.tableName not in audit_tables
]

all_hits = []
now_utc = datetime.now(UTC).replace(tzinfo=None)

for table_name in tables:
    df = spark.table(table_name).limit(500)
    for col_name, dtype in df.dtypes:
        if dtype != "string":
            continue
        for row in df.select(col_name).collect():
            val = row[0]
            if not val:
                continue
            text = str(val)
            for pii_type, pattern in PII_PATTERNS.items():
                match = pattern.search(text)
                if not match:
                    continue
                if pii_type == "PESEL" and not is_valid_pesel(match.group(0)):
                    continue
                if pii_type == "CREDIT_CARD" and not is_valid_luhn(match.group(0)):
                    continue
                all_hits.append(
                    Row(
                        table_name=table_name,
                        column_name=col_name,
                        pii_type=pii_type,
                        sample_value=text[:50],
                        scanned_at=now_utc,
                    )
                )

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
