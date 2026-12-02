"""Generate grafana/dashboards/iot_ids.json (the SOC dashboard) from Python.

    python3 scripts/build_dashboard.py
"""

import json
import os

DS = {"type": "grafana-postgresql-datasource", "uid": "iotids-pg"}
CLASS_COLORS = {"Normal": "green", "DDoS": "red", "Scan": "orange", "Intrusion": "purple"}
_id = 0


def _next_id():
    global _id
    _id += 1
    return _id


def target(sql, fmt="table", ref="A"):
    return {"refId": ref, "datasource": DS, "editorMode": "code", "format": fmt, "rawQuery": True, "rawSql": sql.strip()}


def class_overrides():
    return [{"matcher": {"id": "byName", "options": c},
             "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": col}}]}
            for c, col in CLASS_COLORS.items()]


def class_value_mappings():
    return [{"type": "value", "options": {c: {"color": col, "index": i, "text": c}
                                          for i, (c, col) in enumerate(CLASS_COLORS.items())}}]


def stat(title, sql, x, w, unit="short", thresholds=None, decimals=None, desc=""):
    steps = thresholds or [{"color": "blue", "value": None}]
    p = {"id": _next_id(), "type": "stat", "title": title, "description": desc, "datasource": DS,
         "gridPos": {"x": x, "y": 0, "w": w, "h": 4}, "targets": [target(sql)],
         "fieldConfig": {"defaults": {"unit": unit, "color": {"mode": "thresholds"},
                                      "thresholds": {"mode": "absolute", "steps": steps}}, "overrides": []},
         "options": {"colorMode": "background", "graphMode": "none", "justifyMode": "center", "textMode": "value",
                     "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}}}
    if decimals is not None:
        p["fieldConfig"]["defaults"]["decimals"] = decimals
    return p


def timeseries(title, targets, grid, stack=False, overrides=None, unit="short", desc=""):
    return {"id": _next_id(), "type": "timeseries", "title": title, "description": desc, "datasource": DS,
            "gridPos": grid, "targets": targets,
            "fieldConfig": {"defaults": {"unit": unit, "custom": {
                "drawStyle": "line", "lineWidth": 2, "fillOpacity": 25 if stack else 10,
                "stacking": {"mode": "normal" if stack else "none", "group": "A"},
                "showPoints": "never", "spanNulls": True}}, "overrides": overrides or []},
            "options": {"legend": {"displayMode": "table", "placement": "right", "calcs": ["sum", "max"]},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


def table(title, sql, grid, overrides=None, desc=""):
    return {"id": _next_id(), "type": "table", "title": title, "description": desc, "datasource": DS,
            "gridPos": grid, "targets": [target(sql)],
            "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}}},
                            "overrides": overrides or []},
            "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}}}


def colored_class_column(name):
    return {"matcher": {"id": "byName", "options": name},
            "properties": [{"id": "mappings", "value": class_value_mappings()},
                           {"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}}]}


LAST5 = "window_start >= now() - interval '5 minutes'"
LAST15 = "window_start >= now() - interval '15 minutes'"
RED_ABOVE = lambda v: [{"color": "green", "value": None}, {"color": "orange", "value": v / 2}, {"color": "red", "value": v}]

panels = [
    stat("Traffic (events/min, 5 min)",
         f"SELECT COALESCE(SUM(event_count),0)/5.0 AS v FROM gold_attacks_by_type WHERE {LAST5}", 0, 4,
         decimals=0, desc="Classified flows per minute (all classes)"),
    stat("Attacks detected (5 min)",
         f"SELECT COALESCE(SUM(event_count),0) AS v FROM gold_attacks_by_type WHERE {LAST5} AND attack_type <> 'Normal'",
         4, 4, thresholds=RED_ABOVE(500)),
    stat("Attack ratio (5 min)",
         f"SELECT COALESCE(100.0*SUM(event_count) FILTER (WHERE attack_type <> 'Normal')/NULLIF(SUM(event_count),0),0) AS v "
         f"FROM gold_attacks_by_type WHERE {LAST5}", 8, 4, unit="percent", decimals=1, thresholds=RED_ABOVE(30)),
    stat("IoT devices under attack (5 min)",
         f"SELECT COUNT(DISTINCT device_id) AS v FROM gold_attacks_by_device WHERE {LAST5} "
         f"AND device_type NOT IN ('external','unknown')", 12, 4, thresholds=RED_ABOVE(4)),
    stat("Live model accuracy (1 h)",
         "SELECT COALESCE(SUM(correct_count)::float/NULLIF(SUM(event_count),0),0) AS v FROM gold_attacks_by_type "
         "WHERE window_start >= now() - interval '1 hour'", 16, 4, unit="percentunit", decimals=1,
         thresholds=[{"color": "red", "value": None}, {"color": "orange", "value": 0.8}, {"color": "green", "value": 0.9}],
         desc="Predictions compared with the dataset ground truth"),
    stat("Production model F1",
         "SELECT f1 AS v FROM model_registry WHERE is_current ORDER BY trained_at DESC LIMIT 1", 20, 4,
         unit="percentunit", decimals=1,
         thresholds=[{"color": "red", "value": None}, {"color": "orange", "value": 0.8}, {"color": "green", "value": 0.9}]),

    timeseries("Traffic by detected class (events / minute)",
               [target("SELECT window_start AS time, attack_type AS metric, event_count AS value "
                       "FROM gold_attacks_by_type WHERE $__timeFilter(window_start) ORDER BY 1", "time_series")],
               {"x": 0, "y": 4, "w": 16, "h": 9}, stack=True, overrides=class_overrides(),
               desc="Gold layer: attacks grouped by type, 1-minute windows"),
    {"id": _next_id(), "type": "piechart", "title": "Attack mix (last 15 min)", "datasource": DS,
     "gridPos": {"x": 16, "y": 4, "w": 8, "h": 9},
     "targets": [target(f"SELECT attack_type, SUM(event_count) AS events FROM gold_attacks_by_type "
                        f"WHERE {LAST15} AND attack_type <> 'Normal' GROUP BY 1 ORDER BY 2 DESC")],
     "fieldConfig": {"defaults": {"unit": "short"}, "overrides": class_overrides()},
     "options": {"pieType": "donut", "legend": {"displayMode": "table", "placement": "right", "values": ["value", "percent"]},
                 "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": True},
                 "displayLabels": ["percent"]}},

    {"id": _next_id(), "type": "bargauge", "title": "Most targeted IoT devices (last 15 min)", "datasource": DS,
     "gridPos": {"x": 0, "y": 13, "w": 8, "h": 10},
     "targets": [target(f"SELECT device_id, SUM(event_count) AS attacks FROM gold_attacks_by_device "
                        f"WHERE {LAST15} GROUP BY 1 ORDER BY 2 DESC LIMIT 10")],
     "fieldConfig": {"defaults": {"unit": "short", "color": {"mode": "continuous-YlRd"}, "min": 0}, "overrides": []},
     "options": {"orientation": "horizontal", "displayMode": "gradient", "showUnfilled": True,
                 "valueMode": "color", "namePlacement": "left",
                 "reduceOptions": {"calcs": ["lastNotNull"], "fields": "/^attacks$/", "values": True}}},
    table("Device threat matrix (last 15 min)",
          f"""SELECT device_id AS "Device", device_type AS "Type",
                 COALESCE(SUM(event_count) FILTER (WHERE attack_type='DDoS'),0) AS "DDoS",
                 COALESCE(SUM(event_count) FILTER (WHERE attack_type='Scan'),0) AS "Scan",
                 COALESCE(SUM(event_count) FILTER (WHERE attack_type='Intrusion'),0) AS "Intrusion",
                 SUM(event_count) AS "Total", MAX(unique_sources) AS "Attackers/min",
                 ROUND(MAX(max_confidence)::numeric,3) AS "Max confidence", MAX(last_seen) AS "Last seen"
              FROM gold_attacks_by_device WHERE {LAST15}
              GROUP BY 1,2 ORDER BY "Total" DESC LIMIT 20""",
          {"x": 8, "y": 13, "w": 16, "h": 10},
          overrides=[{"matcher": {"id": "byName", "options": "Total"},
                      "properties": [{"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "gradient"}},
                                     {"id": "color", "value": {"mode": "continuous-YlRd"}}]}]
          + [{"matcher": {"id": "byName", "options": c},
              "properties": [{"id": "custom.cellOptions", "value": {"type": "color-text"}},
                             {"id": "color", "value": {"mode": "fixed", "fixedColor": CLASS_COLORS[c]}}]}
             for c in ("DDoS", "Scan", "Intrusion")],
          desc="Gold layer: attacks grouped by target device and attack type"),

    table("Live security alerts",
          """SELECT event_ts AS "Time", predicted_class AS "Detected", ROUND(confidence::numeric,3) AS "Confidence",
                 device_id AS "Target device", dst_ip || ':' || dst_port AS "Target", src_ip AS "Source",
                 proto AS "Proto", service AS "Service", conn_state AS "State", true_class AS "Ground truth",
                 model_version AS "Model"
             FROM security_alerts ORDER BY event_ts DESC LIMIT 100""",
          {"x": 0, "y": 23, "w": 24, "h": 10},
          overrides=[colored_class_column("Detected"), colored_class_column("Ground truth"),
                     {"matcher": {"id": "byName", "options": "Confidence"},
                      "properties": [{"id": "decimals", "value": 3}]}]),

    timeseries("Attacks on the 5 most targeted devices",
               [target("""WITH top AS (SELECT device_id FROM gold_attacks_by_device WHERE $__timeFilter(window_start)
                                       GROUP BY 1 ORDER BY SUM(event_count) DESC LIMIT 5)
                          SELECT window_start AS time, device_id AS metric, SUM(event_count) AS value
                          FROM gold_attacks_by_device
                          WHERE $__timeFilter(window_start) AND device_id IN (SELECT device_id FROM top)
                          GROUP BY 1,2 ORDER BY 1""", "time_series")],
               {"x": 0, "y": 33, "w": 12, "h": 8}),
    timeseries("Streaming pipeline (per micro-batch)",
               [target('SELECT processed_at AS time, events AS "events", attacks AS "attacks" FROM pipeline_metrics '
                       'WHERE $__timeFilter(processed_at) ORDER BY 1', "time_series", "A"),
                target('SELECT processed_at AS time, batch_seconds AS "batch duration (s)", ingest_lag_s AS "ingest lag (s)" '
                       'FROM pipeline_metrics WHERE $__timeFilter(processed_at) ORDER BY 1', "time_series", "B")],
               {"x": 12, "y": 33, "w": 12, "h": 8},
               overrides=[{"matcher": {"id": "byRegexp", "options": ".*\\(s\\)"},
                           "properties": [{"id": "unit", "value": "s"},
                                          {"id": "custom.axisPlacement", "value": "right"}]}]),

    table("Model registry (Airflow retraining)",
          """SELECT version AS "Version", trained_at AS "Trained", source AS "Source", train_rows AS "Rows",
                 ROUND(accuracy::numeric,4) AS "Accuracy", ROUND(f1::numeric,4) AS "F1",
                 ROUND(champion_f1::numeric,4) AS "Champion F1", promoted AS "Promoted", is_current AS "In production"
             FROM model_registry ORDER BY trained_at DESC LIMIT 10""",
          {"x": 0, "y": 41, "w": 12, "h": 7},
          overrides=[{"matcher": {"id": "byRegexp", "options": "Accuracy|F1|Champion F1"},
                      "properties": [{"id": "decimals", "value": 4}]}]),
    table("Security reports (Spark SQL, hourly)",
          """SELECT generated_at AS "Generated", total_events AS "Events", attack_events AS "Attacks",
                 ROUND(attack_ratio::numeric,2) AS "Attack %", top_attack_type AS "Top attack",
                 top_target_device AS "Top target", ROUND(live_accuracy::numeric,4) AS "Accuracy",
                 incremental_rows AS "New rows (Hudi incr.)"
             FROM security_reports ORDER BY generated_at DESC LIMIT 10""",
          {"x": 12, "y": 41, "w": 12, "h": 7}),
]

dashboard = {
    "uid": "iot-ids-soc",
    "title": "IoT Intrusion Detection - SOC",
    "tags": ["iot", "security", "ids"],
    "timezone": "browser",
    "refresh": "5s",
    "time": {"from": "now-30m", "to": "now"},
    "timepicker": {"refresh_intervals": ["5s", "10s", "30s", "1m", "5m"]},
    "schemaVersion": 39,
    "version": 1,
    "editable": True,
    "graphTooltip": 1,
    "panels": panels,
}

out = os.path.join(os.path.dirname(__file__), "..", "grafana", "dashboards", "iot_ids.json")
with open(out, "w") as fh:
    json.dump(dashboard, fh, indent=2)
print("wrote", os.path.normpath(out), f"({len(panels)} panels)")
