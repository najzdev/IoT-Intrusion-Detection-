"""Train / retrain the multiclass Random Forest (Normal, DDoS, Scan, Intrusion).

Sources:
  --source jsonl   canonical JSON Lines (bootstrap model, before any traffic exists)
  --source silver  the Silver Hudi table (scheduled retraining from live traffic)

The candidate is evaluated on a held-out split. When a model is already in
production it is evaluated on the *same* split, and the candidate is promoted
only if its weighted F1 is not worse (champion / challenger).

The last stdout line is `RESULT_JSON {...}` (pushed to XCom by Airflow).
"""

import argparse
import json
import os
from datetime import datetime, timezone

from pyspark.ml import PipelineModel
from pyspark.ml.evaluation import MulticlassClassificationEvaluator
from pyspark.sql import functions as F

from common import (EVENT_SCHEMA, FEATURE_COLUMNS, MODELS_DIR, SILVER_PATH, ModelRegistry,
                    add_features, build_pipeline, clean_events, get_spark, log, pg_conn, to_json,
                    with_label)
from iot_ids.schema import CATEGORICAL_FEATURES, CLASSES, NUMERIC_FEATURES

def load_data(spark, source, path, since_hours, max_rows):
    if source == "jsonl":
        df = clean_events(spark.read.schema(EVENT_SCHEMA).json(path))
    else:
        df = spark.read.format("hudi").load(SILVER_PATH)
        if since_hours:
            df = df.where(F.col("event_ts") >= F.expr(f"current_timestamp() - INTERVAL {since_hours} HOURS"))
    df = df.select(*NUMERIC_FEATURES, *CATEGORICAL_FEATURES, "true_class").where(F.col("true_class").isin(CLASSES))

    # Stratified cap: at most max_rows/len(classes) rows per class (also rebalances).
    counts = {r["true_class"]: r["count"] for r in df.groupBy("true_class").count().collect()}
    if not counts:
        raise SystemExit("no labelled data to train on")
    cap = max_rows / len(counts)
    df = df.sampleBy("true_class", {c: min(1.0, cap / n) for c, n in counts.items()}, seed=42)

    # Inverse-frequency class weights for the remaining imbalance.
    sampled = {c: min(n, cap) for c, n in counts.items()}
    total = sum(sampled.values())
    weights = {c: total / (len(sampled) * n) for c, n in sampled.items()}
    wmap = F.create_map(*[x for c, w in weights.items() for x in (F.lit(c), F.lit(float(w)))])
    df = with_label(add_features(df)).withColumn("weight", wmap[F.col("true_class")])
    return df, counts


def evaluate(model, test):
    EVALUATOR = MulticlassClassificationEvaluator(labelCol="label", predictionCol="prediction")
    pred = model.transform(test).select("label", "prediction").cache()
    m = {name: round(EVALUATOR.evaluate(pred, {EVALUATOR.metricName: name}), 4)
         for name in ("accuracy", "f1", "weightedPrecision", "weightedRecall")}
    # Spark's *ByLabel metrics throw "key not found" for a class that has no row
    # in the test set (e.g. a retraining window without any scan), so such
    # classes are reported as null instead of crashing the whole run.
    present = {int(r["label"]) for r in pred.select("label").distinct().collect()}
    per_class = {}
    for i, c in enumerate(CLASSES):
        if i not in present:
            per_class[c] = {"precision": None, "recall": None, "f1": None}
            continue
        per_class[c] = {
            k: round(EVALUATOR.evaluate(pred, {EVALUATOR.metricName: metric, EVALUATOR.metricLabel: float(i)}), 4)
            for k, metric in (("precision", "precisionByLabel"), ("recall", "recallByLabel"), ("f1", "fMeasureByLabel"))
        }
    confusion = [{"true": CLASSES[int(r["label"])], "predicted": CLASSES[int(r["prediction"])], "count": r["count"]}
                 for r in pred.groupBy("label", "prediction").count().collect()]
    pred.unpersist()
    return m, per_class, confusion


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["silver", "jsonl"], default="silver")
    ap.add_argument("--input", help="JSONL path when --source jsonl")
    ap.add_argument("--since-hours", type=int, default=0, help="only use recent Silver data (0 = all)")
    ap.add_argument("--max-rows", type=int, default=400_000)
    ap.add_argument("--min-rows", type=int, default=2_000)
    ap.add_argument("--num-trees", type=int, default=80)
    ap.add_argument("--max-depth", type=int, default=12)
    ap.add_argument("--promote", choices=["if-better", "always", "never"], default="if-better")
    ap.add_argument("--tolerance", type=float, default=0.005, help="allowed F1 drop when promoting")
    a = ap.parse_args()

    spark = get_spark("iot-ids-train")
    df, raw_counts = load_data(spark, a.source, a.input, a.since_hours, a.max_rows)
    train, test = df.randomSplit([0.8, 0.2], seed=42)
    train = train.cache()
    n_train, n_test = train.count(), test.count()
    log.info("training rows=%d test rows=%d class counts=%s", n_train, n_test, raw_counts)
    if n_train < a.min_rows:
        raise SystemExit(f"not enough training rows ({n_train} < {a.min_rows})")

    model = build_pipeline(a.num_trees, a.max_depth).fit(train)
    metrics, per_class, confusion = evaluate(model, test)
    rf = model.stages[-1]
    importances = sorted(zip(FEATURE_COLUMNS, rf.featureImportances.toArray().tolist()),
                         key=lambda kv: -kv[1])
    log.info("candidate metrics: %s", metrics)

    registry = ModelRegistry()
    champion = registry.current_version()
    champion_f1 = None
    if champion:
        try:
            champion_f1, _, _ = evaluate(PipelineModel.load(os.path.join(MODELS_DIR, champion)), test)
            champion_f1 = champion_f1["f1"]
        except Exception as exc:  # incompatible / corrupted champion: candidate wins
            log.warning("could not evaluate champion %s: %s", champion, exc)

    if a.promote == "always" or champion is None or champion_f1 is None:
        promote = a.promote != "never"
    elif a.promote == "never":
        promote = False
    else:
        promote = metrics["f1"] >= champion_f1 - a.tolerance

    version = "rf-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(MODELS_DIR, version)
    model.write().overwrite().save(path)
    result = {
        "version": version, "source": a.source, "trained_at": datetime.now(timezone.utc).isoformat(),
        "train_rows": n_train, "test_rows": n_test, "class_counts": raw_counts,
        "metrics": metrics, "per_class": per_class, "confusion": confusion,
        "feature_importance": importances[:15], "params": {"num_trees": a.num_trees, "max_depth": a.max_depth},
        "champion": champion, "champion_f1": champion_f1, "promoted": promote,
    }
    with open(os.path.join(path, "metrics.json"), "w") as fh:
        json.dump(result, fh, indent=2)
    if promote:
        registry.promote(version)
        log.info("PROMOTED %s (f1=%.4f, previous=%s f1=%s)", version, metrics["f1"], champion, champion_f1)
    else:
        log.info("kept champion %s (f1=%s) - candidate f1=%.4f", champion, champion_f1, metrics["f1"])

    try:
        with pg_conn() as conn, conn.cursor() as cur:
            if promote:
                cur.execute("UPDATE model_registry SET is_current = FALSE WHERE is_current")
            cur.execute(
                """INSERT INTO model_registry (version, trained_at, source, train_rows, test_rows, accuracy, f1,
                       weighted_precision, weighted_recall, per_class, confusion, feature_importance,
                       champion_version, champion_f1, promoted, is_current)
                   VALUES (%s, now(), %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (version, a.source, n_train, n_test, metrics["accuracy"], metrics["f1"],
                 metrics["weightedPrecision"], metrics["weightedRecall"], to_json(per_class),
                 to_json(confusion), to_json(importances[:15]), champion, champion_f1, promote, promote))
    except Exception as exc:
        log.warning("could not record model in PostgreSQL: %s", exc)

    spark.stop()
    print("RESULT_JSON " + json.dumps({k: result[k] for k in ("version", "promoted", "metrics", "champion", "champion_f1")}))


if __name__ == "__main__":
    main()
