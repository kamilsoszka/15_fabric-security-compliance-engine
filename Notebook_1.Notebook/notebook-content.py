# Fabric notebook source

# METADATA ********************

# META {
# META   "kernel_info": {
# META     "name": "synapse_pyspark"
# META   },
# META   "dependencies": {}
# META }

# CELL ********************

"""Deploy or update the 'Security Posture Dashboard' PBIR report in Microsoft Fabric."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from typing import Any

import requests
from azure.identity import (
    ClientSecretCredential,
    DefaultAzureCredential,
    InteractiveBrowserCredential,
)

FABRIC_API_BASE = "https://api.fabric.microsoft.com/v1"
FABRIC_SCOPE = "https://api.fabric.microsoft.com/.default"

WORKSPACE_ID = "e045da94-0036-456b-9036-8021399f2e8e"
WORKSPACE_NAME = "15_fabric-security-compliance-engine"
SEMANTIC_MODEL_NAME = "sm_security_posture"
REPORT_NAME = "Security Posture Dashboard"

SCHEMA_PBIR = (
    "https://developer.microsoft.com/json-schemas/fabric/item/report/"
    "definitionProperties/2.0.0/schema.json"
)
SCHEMA_REPORT = (
    "https://developer.microsoft.com/json-schemas/fabric/item/report/"
    "definition/report/3.0.0/schema.json"
)
SCHEMA_VERSION = (
    "https://developer.microsoft.com/json-schemas/fabric/item/report/"
    "definition/versionMetadata/1.0.0/schema.json"
)
SCHEMA_PAGES = (
    "https://developer.microsoft.com/json-schemas/fabric/item/report/"
    "definition/pagesMetadata/1.0.0/schema.json"
)
SCHEMA_PAGE = (
    "https://developer.microsoft.com/json-schemas/fabric/item/report/"
    "definition/page/2.0.0/schema.json"
)
SCHEMA_VISUAL = (
    "https://developer.microsoft.com/json-schemas/fabric/item/report/"
    "definition/visualContainer/2.5.0/schema.json"
)


def stable_id(seed: str) -> str:
    """Generate a deterministic 20-character hex identifier for PBIR artifacts."""
    return hashlib.sha1(seed.encode("utf-8")).hexdigest()[:20]


def b64_json(payload: dict[str, Any]) -> str:
    """Serialize a dictionary to UTF-8 JSON and encode as Base64."""
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def literal(value: str) -> dict[str, Any]:
    """Build a PBIR Literal expression wrapper."""
    return {"expr": {"Literal": {"Value": value}}}


def col_expr(entity: str, prop: str) -> dict[str, Any]:
    """Build a PBIR Column field expression."""
    return {
        "Column": {
            "Expression": {"SourceRef": {"Entity": entity}},
            "Property": prop,
        }
    }


def measure_expr(entity: str, prop: str) -> dict[str, Any]:
    """Build a PBIR Measure field expression."""
    return {
        "Measure": {
            "Expression": {"SourceRef": {"Entity": entity}},
            "Property": prop,
        }
    }


def agg_expr(entity: str, prop: str, func: int) -> dict[str, Any]:
    """Build a PBIR Aggregation field expression (0=Sum, 5=CountNonNull)."""
    return {
        "Aggregation": {
            "Expression": col_expr(entity, prop),
            "Function": func,
        }
    }


def col_projection(entity: str, prop: str) -> dict[str, Any]:
    """Build a Column queryState projection."""
    return {
        "field": col_expr(entity, prop),
        "queryRef": f"{entity}.{prop}",
        "nativeQueryRef": prop,
    }


def measure_projection(entity: str, prop: str) -> dict[str, Any]:
    """Build a Measure queryState projection."""
    return {
        "field": measure_expr(entity, prop),
        "queryRef": f"{entity}.{prop}",
        "nativeQueryRef": prop,
    }


def count_projection(entity: str, prop: str) -> dict[str, Any]:
    """Build a Count (CountNonNull) queryState projection."""
    return {
        "field": agg_expr(entity, prop, func=5),
        "queryRef": f"CountNonNull({entity}.{prop})",
        "nativeQueryRef": f"Count of {prop}",
    }


def title_container_objects(title_text: str) -> dict[str, Any]:
    """Build visualContainerObjects with a visible title and subtle border."""
    escaped = title_text.replace("'", "''")
    return {
        "title": [
            {
                "properties": {
                    "show": literal("true"),
                    "text": literal(f"'{escaped}'"),
                }
            }
        ],
        "border": [
            {
                "properties": {
                    "show": literal("true"),
                    "color": {"solid": {"color": literal("'#E1DFDD'")}},
                    "radius": literal("4D"),
                }
            }
        ],
        "background": [
            {
                "properties": {
                    "show": literal("true"),
                    "color": {"solid": {"color": literal("'#FFFFFF'")}},
                    "transparency": literal("0D"),
                }
            }
        ],
    }


def build_card_visual(
    visual_id: str,
    x: int,
    y: int,
    width: int,
    height: int,
    z: int,
    tab_order: int,
    entity: str,
    measure_name: str,
    title_text: str,
) -> dict[str, Any]:
    """Create a PBIR legacy card visual bound to a single measure."""
    return {
        "$schema": SCHEMA_VISUAL,
        "name": visual_id,
        "position": {
            "x": x,
            "y": y,
            "z": z,
            "width": width,
            "height": height,
            "tabOrder": tab_order,
        },
        "visual": {
            "visualType": "card",
            "query": {
                "queryState": {
                    "Values": {
                        "projections": [measure_projection(entity, measure_name)]
                    }
                }
            },
            "objects": {
                "categoryLabels": [{"properties": {"show": literal("true")}}],
                "labels": [{"properties": {"labelDisplayUnits": literal("1D")}}],
            },
            "visualContainerObjects": title_container_objects(title_text),
            "drillFilterOtherVisuals": True,
        },
    }


def build_risk_score_bg_conditional() -> dict[str, Any]:
    """Build Conditional background color rule for risk_scores[risk_score]."""
    score_agg = agg_expr("risk_scores", "risk_score", func=0)
    return {
        "Conditional": {
            "Cases": [
                {
                    "Condition": {
                        "Comparison": {
                            "ComparisonKind": 2,
                            "Left": score_agg,
                            "Right": literal("70D"),
                        }
                    },
                    "Value": literal("'#D13438'"),
                },
                {
                    "Condition": {
                        "And": {
                            "Left": {
                                "Comparison": {
                                    "ComparisonKind": 2,
                                    "Left": score_agg,
                                    "Right": literal("40D"),
                                }
                            },
                            "Right": {
                                "Comparison": {
                                    "ComparisonKind": 4,
                                    "Left": score_agg,
                                    "Right": literal("69D"),
                                }
                            },
                        }
                    },
                    "Value": literal("'#FF8C00'"),
                },
                {
                    "Condition": {
                        "And": {
                            "Left": {
                                "Comparison": {
                                    "ComparisonKind": 2,
                                    "Left": score_agg,
                                    "Right": literal("1D"),
                                }
                            },
                            "Right": {
                                "Comparison": {
                                    "ComparisonKind": 4,
                                    "Left": score_agg,
                                    "Right": literal("39D"),
                                }
                            },
                        }
                    },
                    "Value": literal("'#FFD700'"),
                },
                {
                    "Condition": {
                        "Comparison": {
                            "ComparisonKind": 0,
                            "Left": score_agg,
                            "Right": literal("0D"),
                        }
                    },
                    "Value": literal("'#107C10'"),
                },
            ]
        }
    }


def build_table_visual(
    visual_id: str,
    x: int,
    y: int,
    width: int,
    height: int,
    z: int,
    tab_order: int,
    title_text: str,
    projections: list[dict[str, Any]],
    sort_items: list[dict[str, Any]] | None = None,
    objects: dict[str, Any] | None = None,
    filters: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Create a PBIR tableEx visual with optional sort, formatting, and filters."""
    query: dict[str, Any] = {
        "queryState": {
            "Values": {
                "projections": projections,
            }
        }
    }
    if sort_items:
        query["sortDefinition"] = {"sort": sort_items}

    visual_body: dict[str, Any] = {
        "visualType": "tableEx",
        "query": query,
        "visualContainerObjects": title_container_objects(title_text),
        "drillFilterOtherVisuals": True,
    }
    if objects:
        visual_body["objects"] = objects

    container: dict[str, Any] = {
        "$schema": SCHEMA_VISUAL,
        "name": visual_id,
        "position": {
            "x": x,
            "y": y,
            "z": z,
            "width": width,
            "height": height,
            "tabOrder": tab_order,
        },
        "visual": visual_body,
    }
    if filters:
        container["filterConfig"] = {"filters": filters}
    return container


def build_donut_visual(
    visual_id: str,
    x: int,
    y: int,
    width: int,
    height: int,
    z: int,
    tab_order: int,
    title_text: str,
    category_entity: str,
    category_col: str,
    measure_entity: str,
    measure_name: str,
) -> dict[str, Any]:
    """Create a PBIR donutChart visual."""
    return {
        "$schema": SCHEMA_VISUAL,
        "name": visual_id,
        "position": {
            "x": x,
            "y": y,
            "z": z,
            "width": width,
            "height": height,
            "tabOrder": tab_order,
        },
        "visual": {
            "visualType": "donutChart",
            "query": {
                "queryState": {
                    "Category": {
                        "projections": [col_projection(category_entity, category_col)]
                    },
                    "Y": {
                        "projections": [
                            measure_projection(measure_entity, measure_name)
                        ]
                    },
                }
            },
            "objects": {
                "legend": [{"properties": {"show": literal("true")}}],
                "labels": [{"properties": {"show": literal("true")}}],
            },
            "visualContainerObjects": title_container_objects(title_text),
            "drillFilterOtherVisuals": True,
        },
    }


def build_slicer_visual(
    visual_id: str,
    x: int,
    y: int,
    width: int,
    height: int,
    z: int,
    tab_order: int,
    title_text: str,
    entity: str,
    column_name: str,
    horizontal_buttons: bool,
) -> dict[str, Any]:
    """Create a PBIR slicer visual (horizontal button tiles or vertical list)."""
    orientation = "1D" if horizontal_buttons else "0D"
    return {
        "$schema": SCHEMA_VISUAL,
        "name": visual_id,
        "position": {
            "x": x,
            "y": y,
            "z": z,
            "width": width,
            "height": height,
            "tabOrder": tab_order,
        },
        "visual": {
            "visualType": "slicer",
            "query": {
                "queryState": {
                    "Values": {
                        "projections": [col_projection(entity, column_name)]
                    }
                }
            },
            "objects": {
                "data": [{"properties": {"mode": literal("'Basic'")}}],
                "general": [{"properties": {"orientation": literal(orientation)}}],
                "selection": [{"properties": {"singleSelect": literal("false")}}],
            },
            "visualContainerObjects": title_container_objects(title_text),
            "drillFilterOtherVisuals": True,
        },
    }


def build_matrix_visual(
    visual_id: str,
    x: int,
    y: int,
    width: int,
    height: int,
    z: int,
    tab_order: int,
    title_text: str,
    row_entity: str,
    row_col: str,
    col_entity: str,
    col_name: str,
    val_entity: str,
    val_col: str,
) -> dict[str, Any]:
    """Create a PBIR pivotTable (matrix) visual with Count aggregation."""
    return {
        "$schema": SCHEMA_VISUAL,
        "name": visual_id,
        "position": {
            "x": x,
            "y": y,
            "z": z,
            "width": width,
            "height": height,
            "tabOrder": tab_order,
        },
        "visual": {
            "visualType": "pivotTable",
            "query": {
                "queryState": {
                    "Rows": {"projections": [col_projection(row_entity, row_col)]},
                    "Columns": {"projections": [col_projection(col_entity, col_name)]},
                    "Values": {"projections": [count_projection(val_entity, val_col)]},
                }
            },
            "visualContainerObjects": title_container_objects(title_text),
            "drillFilterOtherVisuals": True,
        },
    }


def build_p1_filter() -> dict[str, Any]:
    """Build a visual-level filter restricting remediation_plan[priority] to 'P1'."""
    return {
        "name": stable_id("filter_remediation_plan_priority_p1"),
        "field": col_expr("remediation_plan", "priority"),
        "type": "Categorical",
        "filter": {
            "Version": 2,
            "From": [{"Name": "r", "Entity": "remediation_plan", "Type": 0}],
            "Where": [
                {
                    "Condition": {
                        "In": {
                            "Expressions": [
                                {
                                    "Column": {
                                        "Expression": {"SourceRef": {"Source": "r"}},
                                        "Property": "priority",
                                    }
                                }
                            ],
                            "Values": [[{"Literal": {"Value": "'P1'"}}]],
                        }
                    }
                }
            ],
        },
        "howCreated": "User",
    }


def build_pbir_parts(semantic_model_id: str) -> list[dict[str, str]]:
    """Construct all PBIR definition.parts required by the Fabric REST API."""
    parts: list[dict[str, str]] = []

    def add_part(path: str, data: dict[str, Any]) -> None:
        parts.append(
            {
                "path": path,
                "payload": b64_json(data),
                "payloadType": "InlineBase64",
            }
        )

    definition_pbir = {
        "$schema": SCHEMA_PBIR,
        "version": "4.0",
        "datasetReference": {
            "byConnection": {
                "connectionString": f"semanticmodelid={semantic_model_id}",
            }
        },
    }
    add_part("definition.pbir", definition_pbir)

    version_json = {
        "$schema": SCHEMA_VERSION,
        "version": "2.0.0",
    }
    add_part("definition/version.json", version_json)

    base_theme = {
        "name": "CY25SU12",
        "dataColors": [
            "#118DFF",
            "#12239E",
            "#E66C37",
            "#6B007B",
            "#E044A7",
            "#744EC2",
            "#D9B300",
            "#D64550",
        ],
        "background": "#FFFFFF",
        "foreground": "#252423",
        "tableAccent": "#118DFF",
    }
    add_part("StaticResources/SharedResources/BaseThemes/CY25SU12.json", base_theme)

    report_json = {
        "$schema": SCHEMA_REPORT,
        "themeCollection": {
            "baseTheme": {
                "name": "CY25SU12",
                "type": "SharedResources",
                "reportVersionAtImport": {
                    "visual": "2.5.0",
                    "report": "3.0.0",
                    "page": "2.0.0",
                },
            }
        },
        "objects": {
            "outspacePane": [
                {
                    "properties": {
                        "expanded": literal("false"),
                        "visible": literal("true"),
                    }
                }
            ]
        },
        "resourcePackages": [
            {
                "name": "SharedResources",
                "type": "SharedResources",
                "items": [
                    {
                        "name": "CY25SU12",
                        "path": "BaseThemes/CY25SU12.json",
                        "type": "BaseTheme",
                    }
                ],
            }
        ],
        "settings": {
            "useStylableVisualContainerHeader": True,
            "defaultDrillFilterOtherVisuals": True,
            "allowChangeFilterTypes": True,
            "useDefaultAggregateDisplayName": True,
            "useEnhancedTooltips": True,
        },
    }
    add_part("definition/report.json", report_json)

    page1_id = stable_id("page_executive_view")
    page2_id = stable_id("page_remediation_plan")
    page3_id = stable_id("page_pii_details")

    pages_json = {
        "$schema": SCHEMA_PAGES,
        "pageOrder": [page1_id, page2_id, page3_id],
        "activePageName": page1_id,
    }
    add_part("definition/pages/pages.json", pages_json)

    page_specs = [
        (page1_id, "Executive View"),
        (page2_id, "Remediation Plan"),
        (page3_id, "PII Details"),
    ]
    for page_id, display_name in page_specs:
        add_part(
            f"definition/pages/{page_id}/page.json",
            {
                "$schema": SCHEMA_PAGE,
                "name": page_id,
                "displayName": display_name,
                "displayOption": "FitToPage",
                "width": 1280,
                "height": 720,
            },
        )

    # ------------------------------------------------------------------
    # Page 1: Executive View
    # ------------------------------------------------------------------
    p1_kpis = [
        ("risk_scores", "Tables with PII", "Tables with PII"),
        ("risk_scores", "Avg Risk Score", "Avg Risk Score"),
        ("risk_scores", "High Risk Tables", "High Risk Tables"),
        ("remediation_plan", "Open Remediation Items", "Open Remediation Items"),
    ]
    for idx, (entity, measure_name, title_text) in enumerate(p1_kpis):
        vid = stable_id(f"p1_kpi_{idx}_{measure_name}")
        x_pos = 20 + idx * 315
        visual = build_card_visual(
            visual_id=vid,
            x=x_pos,
            y=20,
            width=295,
            height=115,
            z=idx * 100,
            tab_order=idx * 100,
            entity=entity,
            measure_name=measure_name,
            title_text=title_text,
        )
        add_part(f"definition/pages/{page1_id}/visuals/{vid}/visual.json", visual)

    p1_risk_table_id = stable_id("p1_table_risk_posture")
    p1_risk_table = build_table_visual(
        visual_id=p1_risk_table_id,
        x=20,
        y=155,
        width=760,
        height=545,
        z=500,
        tab_order=500,
        title_text="Table Risk Posture",
        projections=[
            col_projection("risk_scores", "display_name"),
            col_projection("risk_scores", "pii_hits"),
            col_projection("risk_scores", "pii_types"),
            col_projection("risk_scores", "pii_columns"),
            col_projection("risk_scores", "risk_score"),
            measure_projection("risk_scores", "Risk Severity"),
        ],
        sort_items=[
            {
                "field": col_expr("risk_scores", "risk_score"),
                "direction": "Descending",
            }
        ],
        objects={
            "values": [
                {
                    "properties": {
                        "backColor": {
                            "solid": {"color": build_risk_score_bg_conditional()}
                        }
                    },
                    "selector": {"metadata": "risk_scores.risk_score"},
                }
            ]
        },
    )
    add_part(
        f"definition/pages/{page1_id}/visuals/{p1_risk_table_id}/visual.json",
        p1_risk_table,
    )

    p1_donut_id = stable_id("p1_donut_priority")
    p1_donut = build_donut_visual(
        visual_id=p1_donut_id,
        x=800,
        y=155,
        width=460,
        height=265,
        z=600,
        tab_order=600,
        title_text="Open Remediation by Priority",
        category_entity="remediation_plan",
        category_col="priority",
        measure_entity="remediation_plan",
        measure_name="Open Remediation Items",
    )
    add_part(
        f"definition/pages/{page1_id}/visuals/{p1_donut_id}/visual.json",
        p1_donut,
    )

    p1_top_p1_id = stable_id("p1_table_top_p1")
    p1_top_p1 = build_table_visual(
        visual_id=p1_top_p1_id,
        x=800,
        y=435,
        width=460,
        height=265,
        z=700,
        tab_order=700,
        title_text="Top P1",
        projections=[
            col_projection("remediation_plan", "display_name"),
            col_projection("remediation_plan", "recommended_action"),
            col_projection("remediation_plan", "risk_score"),
        ],
        sort_items=[
            {
                "field": col_expr("remediation_plan", "risk_score"),
                "direction": "Descending",
            }
        ],
        filters=[build_p1_filter()],
    )
    add_part(
        f"definition/pages/{page1_id}/visuals/{p1_top_p1_id}/visual.json",
        p1_top_p1,
    )

    # ------------------------------------------------------------------
    # Page 2: Remediation Plan
    # ------------------------------------------------------------------
    p2_card_id = stable_id("p2_card_remediation_coverage")
    p2_card = build_card_visual(
        visual_id=p2_card_id,
        x=20,
        y=20,
        width=300,
        height=120,
        z=100,
        tab_order=100,
        entity="risk_scores",
        measure_name="Remediation Coverage %",
        title_text="Remediation Coverage %",
    )
    add_part(
        f"definition/pages/{page2_id}/visuals/{p2_card_id}/visual.json",
        p2_card,
    )

    p2_slicer_id = stable_id("p2_slicer_priority")
    p2_slicer = build_slicer_visual(
        visual_id=p2_slicer_id,
        x=340,
        y=20,
        width=920,
        height=120,
        z=200,
        tab_order=200,
        title_text="Priority",
        entity="remediation_plan",
        column_name="priority",
        horizontal_buttons=True,
    )
    add_part(
        f"definition/pages/{page2_id}/visuals/{p2_slicer_id}/visual.json",
        p2_slicer,
    )

    p2_table_id = stable_id("p2_table_remediation_plan")
    p2_table = build_table_visual(
        visual_id=p2_table_id,
        x=20,
        y=160,
        width=1240,
        height=540,
        z=300,
        tab_order=300,
        title_text="Remediation Plan",
        projections=[
            col_projection("remediation_plan", "priority"),
            col_projection("remediation_plan", "display_name"),
            col_projection("remediation_plan", "issue_type"),
            col_projection("remediation_plan", "risk_score"),
            col_projection("remediation_plan", "recommended_action"),
        ],
        sort_items=[
            {
                "field": col_expr("remediation_plan", "priority"),
                "direction": "Ascending",
            },
            {
                "field": col_expr("remediation_plan", "risk_score"),
                "direction": "Descending",
            },
        ],
    )
    add_part(
        f"definition/pages/{page2_id}/visuals/{p2_table_id}/visual.json",
        p2_table,
    )

    # ------------------------------------------------------------------
    # Page 3: PII Details
    # ------------------------------------------------------------------
    p3_card_id = stable_id("p3_card_pii_hit_rate")
    p3_card = build_card_visual(
        visual_id=p3_card_id,
        x=20,
        y=20,
        width=300,
        height=120,
        z=100,
        tab_order=100,
        entity="risk_scores",
        measure_name="PII Hit Rate %",
        title_text="PII Hit Rate %",
    )
    add_part(
        f"definition/pages/{page3_id}/visuals/{p3_card_id}/visual.json",
        p3_card,
    )

    p3_slicer_id = stable_id("p3_slicer_pii_type")
    p3_slicer = build_slicer_visual(
        visual_id=p3_slicer_id,
        x=20,
        y=160,
        width=300,
        height=540,
        z=200,
        tab_order=200,
        title_text="PII Type",
        entity="scan_results",
        column_name="pii_type",
        horizontal_buttons=False,
    )
    add_part(
        f"definition/pages/{page3_id}/visuals/{p3_slicer_id}/visual.json",
        p3_slicer,
    )

    p3_matrix_id = stable_id("p3_matrix_pii_details")
    p3_matrix = build_matrix_visual(
        visual_id=p3_matrix_id,
        x=340,
        y=20,
        width=920,
        height=680,
        z=300,
        tab_order=300,
        title_text="PII Detections by Table and Type",
        row_entity="scan_results",
        row_col="table_name",
        col_entity="scan_results",
        col_name="pii_type",
        val_entity="scan_results",
        val_col="pii_type",
    )
    add_part(
        f"definition/pages/{page3_id}/visuals/{p3_matrix_id}/visual.json",
        p3_matrix,
    )

    return parts


def get_fabric_token() -> str:
    """Acquire a Bearer token for the Microsoft Fabric REST API."""
    tenant_id = os.getenv("FABRIC_TENANT_ID")
    client_id = os.getenv("FABRIC_CLIENT_ID")
    client_secret = os.getenv("FABRIC_CLIENT_SECRET")

    if tenant_id and client_id and client_secret:
        print("Authenticating with ClientSecretCredential...")
        credential = ClientSecretCredential(
            tenant_id=tenant_id,
            client_id=client_id,
            client_secret=client_secret,
        )
        return credential.get_token(FABRIC_SCOPE).token

    try:
        import notebookutils

        for audience in ("https://api.fabric.microsoft.com", "pbi"):
            try:
                token = notebookutils.credentials.getToken(audience)
                if token:
                    print(
                        "Authenticating with Fabric notebookutils "
                        f"(audience='{audience}')..."
                    )
                    return token
            except Exception:
                continue
    except ImportError:
        pass

    try:
        print("Authenticating with DefaultAzureCredential...")
        credential = DefaultAzureCredential()
        return credential.get_token(FABRIC_SCOPE).token
    except Exception as exc:
        print(f"DefaultAzureCredential failed ({exc}); falling back to browser auth...")
        browser_cred = InteractiveBrowserCredential(tenant_id=tenant_id)
        return browser_cred.get_token(FABRIC_SCOPE).token


def list_workspace_items(
    session: requests.Session,
    workspace_id: str,
    item_type: str,
) -> list[dict[str, Any]]:
    """List all items of a given type in the Fabric workspace (handling pagination)."""
    items: list[dict[str, Any]] = []
    url: str | None = f"{FABRIC_API_BASE}/workspaces/{workspace_id}/items"
    params: dict[str, str] | None = {"type": item_type}

    while url:
        resp = session.get(url, params=params, timeout=60)
        if not resp.ok:
            raise RuntimeError(
                f"Failed to list {item_type} items ({resp.status_code}): {resp.text}"
            )
        data = resp.json()
        items.extend(data.get("value", []))
        continuation_uri = data.get("continuationUri")
        continuation_token = data.get("continuationToken")
        if continuation_uri:
            url = continuation_uri
            params = None
        elif continuation_token:
            url = f"{FABRIC_API_BASE}/workspaces/{workspace_id}/items"
            params = {"type": item_type, "continuationToken": continuation_token}
        else:
            url = None

    return items


def poll_lro(
    session: requests.Session,
    operation_url: str,
    retry_after_default: int = 2,
    timeout_seconds: int = 300,
) -> dict[str, Any]:
    """Poll a Fabric Long-Running Operation until Succeeded, Failed, or timeout."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        resp = session.get(operation_url, timeout=60)
        if not resp.ok:
            raise RuntimeError(
                f"LRO polling failed ({resp.status_code}): {resp.text}"
            )
        body = resp.json() if resp.text else {}
        status = body.get("status") or body.get("operationStatus")
        print(f"  LRO status: {status}")

        if status == "Succeeded":
            result_resp = session.get(f"{operation_url}/result", timeout=60)
            if result_resp.ok and result_resp.text:
                return result_resp.json()
            return body

        if status in {"Failed", "Cancelled"}:
            raise RuntimeError(f"LRO ended with status={status}: {body}")

        retry_after = int(resp.headers.get("Retry-After", retry_after_default))
        time.sleep(max(retry_after, 1))

    raise TimeoutError(f"LRO timed out after {timeout_seconds}s: {operation_url}")


def find_item_by_name(
    items: list[dict[str, Any]],
    display_name: str,
) -> dict[str, Any] | None:
    """Return the first workspace item matching displayName."""
    for item in items:
        if item.get("displayName") == display_name:
            return item
    return None


def deploy_report() -> None:
    """Resolve semantic model, build PBIR parts, and create or update the report."""
    token = get_fabric_token()
    session = requests.Session()
    session.headers.update(
        {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }
    )

    print(
        f"Resolving SemanticModel '{SEMANTIC_MODEL_NAME}' in workspace "
        f"'{WORKSPACE_NAME}' ({WORKSPACE_ID})..."
    )
    semantic_models = list_workspace_items(session, WORKSPACE_ID, "SemanticModel")
    sm_item = find_item_by_name(semantic_models, SEMANTIC_MODEL_NAME)
    if not sm_item:
        available = [m.get("displayName") for m in semantic_models]
        raise RuntimeError(
            f"SemanticModel '{SEMANTIC_MODEL_NAME}' not found. Available: {available}"
        )
    semantic_model_id = sm_item["id"]
    print(f"Found SemanticModel ID: {semantic_model_id}")

    print(f"Building PBIR payload for '{REPORT_NAME}'...")
    parts = build_pbir_parts(semantic_model_id)
    print(f"Prepared {len(parts)} PBIR definition parts.")

    reports = list_workspace_items(session, WORKSPACE_ID, "Report")
    existing_report = find_item_by_name(reports, REPORT_NAME)

    if existing_report:
        report_id = existing_report["id"]
        print(
            f"Report '{REPORT_NAME}' already exists (ID: {report_id}). "
            "Calling updateDefinition..."
        )
        url = (
            f"{FABRIC_API_BASE}/workspaces/{WORKSPACE_ID}/items/"
            f"{report_id}/updateDefinition"
        )
        resp = session.post(
            url,
            json={"definition": {"parts": parts}},
            timeout=120,
        )
        if resp.status_code in {200, 201}:
            print("Report definition updated synchronously.")
        elif resp.status_code == 202:
            op_url = resp.headers.get("Location") or resp.headers.get(
                "Operation-Location"
            )
            if not op_url:
                raise RuntimeError("202 Accepted received without Location header.")
            print(f"Polling updateDefinition LRO: {op_url}")
            poll_lro(
                session,
                op_url,
                retry_after_default=int(resp.headers.get("Retry-After", "2")),
            )
        else:
            raise RuntimeError(
                f"updateDefinition failed ({resp.status_code}): {resp.text}"
            )
    else:
        print(f"Report '{REPORT_NAME}' not found. Creating new PBIR Report...")
        url = f"{FABRIC_API_BASE}/workspaces/{WORKSPACE_ID}/items"
        payload = {
            "displayName": REPORT_NAME,
            "type": "Report",
            "definition": {"parts": parts},
        }
        resp = session.post(url, json=payload, timeout=120)
        if resp.status_code in {200, 201}:
            created = resp.json()
            report_id = created["id"]
            print(f"Report created synchronously (ID: {report_id}).")
        elif resp.status_code == 202:
            op_url = resp.headers.get("Location") or resp.headers.get(
                "Operation-Location"
            )
            if not op_url:
                raise RuntimeError("202 Accepted received without Location header.")
            print(f"Polling create Report LRO: {op_url}")
            result = poll_lro(
                session,
                op_url,
                retry_after_default=int(resp.headers.get("Retry-After", "2")),
            )
            report_id = result.get("id")
            if not report_id:
                refreshed = find_item_by_name(
                    list_workspace_items(session, WORKSPACE_ID, "Report"),
                    REPORT_NAME,
                )
                if not refreshed:
                    raise RuntimeError(
                        "Report creation succeeded, but item ID could not be resolved."
                    )
                report_id = refreshed["id"]
        else:
            raise RuntimeError(
                f"Create report failed ({resp.status_code}): {resp.text}"
            )

    report_url = (
        f"https://app.fabric.microsoft.com/groups/{WORKSPACE_ID}/reports/{report_id}"
    )
    print(f"Done! reportId={report_id}")
    print(f"Report URL: {report_url}")


if __name__ == "__main__":
    deploy_report()

# METADATA ********************

# META {
# META   "language": "python",
# META   "language_group": "synapse_pyspark"
# META }
