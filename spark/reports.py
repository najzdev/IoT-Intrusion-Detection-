"""Background statistics + security report with Spark SQL.

Runs on a schedule (Airflow). It:
  1. registers the Silver / Gold Hudi tables as SQL views,
  2. uses a Hudi *incremental query* to measure what arrived since the last report,
  3. computes traffic & classification statistics with Spark SQL,
  4. writes an HTML + JSON report to <lakehouse>/reports and the summary/stats to PostgreSQL.
"""

import argparse
import html
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

from pyspark.sql import functions as F

from common import (GOLD_DEVICE_PATH, GOLD_TYPE_PATH, REPORTS_DIR, SILVER_PATH, get_spark, log,
                    pg_conn, pg_upsert, table_exists, to_json)

STATE_FILE = os.path.join(REPORTS_DIR, "_state.json")


def rows(df):
    return [r.asDict() for r in df.collect()]


def incremental_delta(spark):
    """Hudi incremental query: rows committed to Silver since the previous report."""
    state = {}
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as fh:
            state = json.load(fh)
    begin = state.get("last_commit", "000")
    inc = (spark.read.format("hudi")
           .option("hoodie.datasource.query.type", "incremental")
           .option("hoodie.datasource.read.begin.instanttime", begin)
           .load(SILVER_PATH))
    agg = inc.agg(F.count("*").alias("n"), F.max("_hoodie_commit_time").alias("last")).first()
    return begin, agg["n"], agg["last"] or begin


def build_html(summary, sections):
    def table(data):
        if not data:
            return "<p><em>no data</em></p>"
        cols = list(data[0].keys())
        head = "".join(f"<th>{html.escape(c)}</th>" for c in cols)
        body = "".join("<tr>" + "".join(f"<td>{html.escape(str(r[c]))}</td>" for c in cols) + "</tr>" for r in data)
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"

    kpis = "".join(f"<div class='kpi'><span>{html.escape(k)}</span><b>{html.escape(str(v))}</b></div>"
                   for k, v in summary.items() if k not in ("report_id",))
    parts = "".join(f"<h2>{html.escape(t)}</h2>{table(d)}" for t, d in sections.items())
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>IoT IDS security report</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#1c2330;background:#f7f8fa}}
h1{{margin:0 0 .3rem}}.kpis{{display:flex;flex-wrap:wrap;gap:.6rem;margin:1rem 0}}
.kpi{{background:#fff;border:1px solid #dde1e7;border-radius:8px;padding:.6rem .9rem}}
.kpi span{{display:block;font-size:.75rem;color:#5b6472}}.kpi b{{font-size:1.1rem}}
table{{border-collapse:collapse;background:#fff;margin-bottom:1.5rem;font-size:.85rem}}
th,td{{border:1px solid #dde1e7;padding:.3rem .6rem;text-align:left}}th{{background:#eef1f5}}</style></head>
<body><h1>IoT Intrusion Detection - security report</h1><p>{html.escape(summary['period'])}</p>
<div class="kpis">{kpis}</div>{parts}</body></html>"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=int, default=1, help="reporting period")
    a = ap.parse_args()

    if not table_exists(SILVER_PATH):
        log.warning("Silver table does not exist yet - nothing to report")
        print("RESULT_JSON " + json.dumps({"skipped": True}))
        return

    spark = get_spark("iot-ids-reports")
    end = datetime.now(timezone.utc).replace(tzinfo=None)
    start = end - timedelta(hours=a.hours)
    spark.read.format("hudi").load(SILVER_PATH).createOrReplaceTempView("silver_all")
    if table_exists(GOLD_TYPE_PATH):
        spark.read.format("hudi").load(GOLD_TYPE_PATH).createOrReplaceTempView("gold_attacks_by_type")
    if table_exists(GOLD_DEVICE_PATH):
        spark.read.format("hudi").load(GOLD_DEVICE_PATH).createOrReplaceTempView("gold_attacks_by_device")
    dates = sorted({(start + timedelta(days=i)).strftime("%Y-%m-%d") for i in range((end - start).days + 2)})
    spark.sql(f"""
        SELECT * FROM silver_all
        WHERE event_date IN ({', '.join(repr(d) for d in dates)})
          AND event_ts >= TIMESTAMP '{start:%Y-%m-%d %H:%M:%S}' AND event_ts < TIMESTAMP '{end:%Y-%m-%d %H:%M:%S}'
    """).createOrReplaceTempView("silver")
    spark.catalog.cacheTable("silver")

    q = {
        "Traffic by predicted class": """
            SELECT predicted_class, COUNT(*) AS events,
                   ROUND(100 * COUNT(*) / SUM(COUNT(*)) OVER (), 2) AS pct,
                   ROUND(AVG(confidence), 3) AS avg_confidence,
                   ROUND(AVG(total_bytes), 1) AS avg_bytes, ROUND(AVG(duration), 4) AS avg_duration_s
            FROM silver GROUP BY predicted_class ORDER BY events DESC""",
        "Most targeted IoT devices": """
            SELECT device_id, device_type, COUNT(*) AS attacks,
                   MAX_BY(predicted_class, cnt) AS main_attack, COUNT(DISTINCT src_ip) AS unique_sources
            FROM (SELECT *, COUNT(*) OVER (PARTITION BY device_id, predicted_class) AS cnt
                  FROM silver WHERE predicted_class <> 'Normal')
            GROUP BY device_id, device_type ORDER BY attacks DESC LIMIT 10""",
        "Top attacking sources": """
            SELECT src_ip, COUNT(*) AS attacks, COUNT(DISTINCT device_id) AS devices_hit,
                   COLLECT_SET(predicted_class) AS attack_types
            FROM silver WHERE predicted_class <> 'Normal'
            GROUP BY src_ip ORDER BY attacks DESC LIMIT 10""",
        "Attack surface (attack type x destination port)": """
            SELECT predicted_class AS attack_type, dst_port, proto, COUNT(*) AS events
            FROM silver WHERE predicted_class <> 'Normal'
            GROUP BY predicted_class, dst_port, proto ORDER BY events DESC LIMIT 15""",
        "Live confusion matrix (ground truth x prediction)": """
            SELECT true_class, predicted_class, COUNT(*) AS events
            FROM silver WHERE true_class IS NOT NULL
            GROUP BY true_class, predicted_class ORDER BY true_class, events DESC""",
        "Model quality by version": """
            SELECT model_version, COUNT(*) AS events,
                   ROUND(AVG(CASE WHEN predicted_class = true_class THEN 1.0 ELSE 0.0 END), 4) AS accuracy,
                   ROUND(AVG(confidence), 4) AS avg_confidence
            FROM silver WHERE true_class IS NOT NULL GROUP BY model_version ORDER BY model_version""",
        "Attack peaks per minute (Gold)": """
            SELECT window_start, attack_type, event_count FROM gold_attacks_by_type
            WHERE attack_type <> 'Normal' AND window_start >= TIMESTAMP '{start}'
            ORDER BY event_count DESC LIMIT 10""".replace("{start}", f"{start:%Y-%m-%d %H:%M:%S}"),
    }
    sections = {}
    for title, sql in q.items():
        try:
            sections[title] = rows(spark.sql(sql))
        except Exception as exc:  # e.g. Gold view missing on first run
            log.warning("section %r skipped: %s", title, exc)
            sections[title] = []

    totals = spark.sql("""
        SELECT COUNT(*) AS total, SUM(CASE WHEN predicted_class <> 'Normal' THEN 1 ELSE 0 END) AS attacks,
               AVG(CASE WHEN predicted_class = true_class THEN 1.0 ELSE 0.0 END) AS acc,
               COUNT(DISTINCT CASE WHEN predicted_class <> 'Normal' THEN device_id END) AS devices
        FROM silver""").first()
    begin, new_rows, last_commit = incremental_delta(spark)
    top_dev = sections["Most targeted IoT devices"][0]["device_id"] if sections["Most targeted IoT devices"] else None
    attack_rows = [r for r in sections["Traffic by predicted class"] if r["predicted_class"] != "Normal"]
    top_attack = attack_rows[0]["predicted_class"] if attack_rows else None

    report_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    total = totals["total"] or 0
    attacks = totals["attacks"] or 0
    summary = {
        "report_id": report_id,
        "period": f"{start:%Y-%m-%d %H:%M} -> {end:%Y-%m-%d %H:%M} UTC",
        "total events": total,
        "attack events": attacks,
        "attack ratio %": round(100 * attacks / total, 2) if total else 0,
        "devices attacked": totals["devices"] or 0,
        "top attack type": top_attack,
        "most targeted device": top_dev,
        "live accuracy": round(totals["acc"] or 0, 4),
        "new rows since last report (Hudi incremental)": new_rows,
    }

    os.makedirs(REPORTS_DIR, exist_ok=True)
    base = os.path.join(REPORTS_DIR, f"security_report_{report_id}")
    with open(base + ".html", "w") as fh:
        fh.write(build_html(summary, sections))
    with open(base + ".json", "w") as fh:
        json.dump({"summary": summary, "sections": sections}, fh, indent=2, default=str)
    with open(STATE_FILE, "w") as fh:
        json.dump({"last_commit": last_commit, "report_id": report_id}, fh)

    stats = []
    for r in sections["Traffic by predicted class"]:
        for metric in ("events", "pct", "avg_confidence", "avg_bytes", "avg_duration_s"):
            stats.append((report_id, "class", r["predicted_class"], metric, float(r[metric] or 0)))
    for r in sections["Most targeted IoT devices"]:
        stats.append((report_id, "device", r["device_id"], "attacks", float(r["attacks"])))
    for r in sections["Top attacking sources"]:
        stats.append((report_id, "source", r["src_ip"], "attacks", float(r["attacks"])))
    for r in sections["Model quality by version"]:
        stats.append((report_id, "model", r["model_version"], "accuracy", float(r["accuracy"] or 0)))

    with pg_conn() as conn:
        pg_upsert(conn, "security_reports",
                  ["report_id", "generated_at", "period_start", "period_end", "total_events", "attack_events",
                   "attack_ratio", "devices_attacked", "top_attack_type", "top_target_device", "live_accuracy",
                   "incremental_rows", "report_path", "summary"],
                  [(report_id, datetime.now(timezone.utc), start, end, total, attacks, summary["attack ratio %"],
                    summary["devices attacked"], top_attack, top_dev, summary["live accuracy"], new_rows,
                    base + ".html", to_json({"summary": summary, "sections": sections}))],
                  ["report_id"])
        pg_upsert(conn, "traffic_stats", ["report_id", "dimension", "dim_value", "metric", "value"], stats,
                  ["report_id", "dimension", "dim_value", "metric"])

    log.info("report %s written: %s", report_id, base + ".html")
    spark.stop()
    print("RESULT_JSON " + json.dumps({k: summary[k] for k in ("report_id", "total events", "attack events",
                                                                "top attack type", "most targeted device")}))


if __name__ == "__main__":
    main()
