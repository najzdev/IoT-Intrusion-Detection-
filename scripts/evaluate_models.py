"""Offline model evaluation: compare the production Random Forest with baselines.

Runs on any TON_IoT / CICIoT2023 CSV (or the synthetic sample) and reuses the
exact production code path (adapters -> clean_events -> add_features ->
train_model.load_data / evaluate), so the numbers describe the real model.

Models compared (same 80/20 split, same seed, same class weights):
  rf_production      common.build_pipeline() - 80 trees, depth 12 (what is deployed)
  rf_small           20 trees, depth 8 (cheaper alternative)
  rf_no_ports        production RF without src_port / dst_port (leakage check)
  decision_tree      single tree, depth 12
  logistic_regression  one-hot categories + scaled numerics, multinomial

Writes to --out: results.json, results.md and, if matplotlib is installed,
f1_by_model.png and confusion_rf_production.png.

Example (inside the Spark image, no Kafka/Postgres needed):
    python3 scripts/evaluate_models.py --file data/raw/train_test_network.csv --out reports/evaluation
"""

import argparse
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "spark"))

from pyspark.ml import Pipeline  # noqa: E402
from pyspark.ml.classification import (DecisionTreeClassifier, LogisticRegression,  # noqa: E402
                                       RandomForestClassifier)
from pyspark.ml.feature import OneHotEncoder, StandardScaler, StringIndexer, VectorAssembler  # noqa: E402
from pyspark.sql import SparkSession  # noqa: E402
from pyspark.sql import functions as F  # noqa: E402

import common  # noqa: E402
import train_model  # noqa: E402
from iot_ids.adapters import iter_events  # noqa: E402
from iot_ids.schema import CATEGORICAL_FEATURES, CLASSES  # noqa: E402

PORT_FEATURES = {"src_port", "dst_port"}
MODEL_NAMES = ["rf_production", "rf_small", "rf_no_ports", "decision_tree", "logistic_regression"]


# ----------------------------------------------------------------- models
def _indexer():
    return StringIndexer(inputCols=CATEGORICAL_FEATURES, outputCols=common.INDEXED, handleInvalid="keep")


def _assembler(cols, out="features"):
    return VectorAssembler(inputCols=cols, outputCol=out, handleInvalid="keep")


def _rf(num_trees, max_depth):
    # Same hyper-parameters as common.build_pipeline() apart from size.
    return RandomForestClassifier(featuresCol="features", labelCol="label", weightCol="weight",
                                  numTrees=num_trees, maxDepth=max_depth, maxBins=64,
                                  minInstancesPerNode=2, subsamplingRate=0.8,
                                  featureSubsetStrategy="sqrt", seed=42)


def candidate_models():
    no_ports = [c for c in common.FEATURE_COLUMNS if c not in PORT_FEATURES]
    numeric = [c for c in common.FEATURE_COLUMNS if c not in common.INDEXED]
    onehot = [f"{c}_oh" for c in common.INDEXED]
    return {
        "rf_production": common.build_pipeline(),
        "rf_small": Pipeline(stages=[_indexer(), _assembler(common.FEATURE_COLUMNS), _rf(20, 8)]),
        "rf_no_ports": Pipeline(stages=[_indexer(), _assembler(no_ports), _rf(80, 12)]),
        "decision_tree": Pipeline(stages=[
            _indexer(), _assembler(common.FEATURE_COLUMNS),
            DecisionTreeClassifier(featuresCol="features", labelCol="label", weightCol="weight",
                                   maxDepth=12, maxBins=64, minInstancesPerNode=2, seed=42)]),
        "logistic_regression": Pipeline(stages=[
            _indexer(),
            OneHotEncoder(inputCols=common.INDEXED, outputCols=onehot, handleInvalid="keep"),
            _assembler(numeric, "numeric"),
            StandardScaler(inputCol="numeric", outputCol="numeric_scaled"),
            _assembler(["numeric_scaled", *onehot]),
            LogisticRegression(featuresCol="features", labelCol="label", weightCol="weight",
                               family="multinomial", maxIter=100, regParam=0.001)]),
    }


# --------------------------------------------------------------- helpers
def csv_to_jsonl(path, dataset, out):
    n = 0
    with open(out, "w") as fh:
        for _idx, _raw, ev in iter_events(path, dataset):
            fh.write(json.dumps(ev) + "\n")
            n += 1
    return n


def scoring_rate(model, test, n_test):
    """Rows per second for model.transform(), forcing the prediction to be computed."""
    t0 = time.time()
    model.transform(test).agg(F.sum("prediction")).collect()
    return round(n_test / max(time.time() - t0, 1e-6))


def class_distribution(df):
    return {r["true_class"]: r["count"] for r in df.groupBy("true_class").count().collect()}


def _fmt(v):
    return "n/a" if v is None else f"{v:.4f}"


def macro_f1(per_class):
    """Mean F1 over the classes present in the test set (absent classes are null)."""
    f1s = [v["f1"] for v in per_class.values() if v["f1"] is not None]
    return round(sum(f1s) / len(f1s), 4) if f1s else None


def write_markdown(results, path):
    lines = [f"# Model evaluation - `{results['dataset_file']}`", "",
             f"Rows used: {results['rows']} (train {results['train_rows']}, test {results['test_rows']}), "
             f"split 80/20, seed 42.", "",
             "Test-set class distribution: "
             + ", ".join(f"{c} {results['test_distribution'].get(c, 0)}" for c in CLASSES), "",
             "| Model | Accuracy | Weighted F1 | Macro F1 | "
             + " | ".join(f"F1 {c}" for c in CLASSES) + " | Train (s) | Scoring (rows/s) |",
             "|---|---|---|---|" + "---|" * len(CLASSES) + "---|---|"]
    for name, r in results["models"].items():
        lines.append(f"| {name} | {r['metrics']['accuracy']:.4f} | {r['metrics']['f1']:.4f} | "
                     f"{_fmt(r['macro_f1'])} | "
                     + " | ".join(_fmt(r['per_class'][c]['f1']) for c in CLASSES)
                     + f" | {r['train_seconds']} | {r['scoring_rows_per_s']} |")
    prod = results["models"].get("rf_production")
    if prod:
        lines += ["", "## Confusion matrix - rf_production (rows = true, columns = predicted)", "",
                  "| true \\ predicted | " + " | ".join(CLASSES) + " |", "|---|" + "---|" * len(CLASSES)]
        cm = {(c["true"], c["predicted"]): c["count"] for c in prod["confusion"]}
        for t in CLASSES:
            lines.append(f"| {t} | " + " | ".join(str(cm.get((t, p), 0)) for p in CLASSES) + " |")
        lines += ["", "## Top features - rf_production", "", "| Feature | Importance |", "|---|---|"]
        lines += [f"| {f} | {imp:.4f} |" for f, imp in prod["feature_importance"][:10]]
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")


def write_plots(results, out_dir):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed - skipping plots")
        return
    names = list(results["models"])
    x = range(len(CLASSES))
    width = 0.8 / len(names)
    fig, ax = plt.subplots(figsize=(9, 4.5))
    for i, name in enumerate(names):
        f1s = [results["models"][name]["per_class"][c]["f1"] or 0.0 for c in CLASSES]
        ax.bar([p + i * width for p in x], f1s, width, label=name)
    ax.set_xticks([p + width * (len(names) - 1) / 2 for p in x])
    ax.set_xticklabels(CLASSES)
    ax.set_ylabel("F1 score")
    ax.set_ylim(0, 1.05)
    ax.set_title("Per-class F1 by model")
    ax.legend(fontsize=8, loc="lower left")
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "f1_by_model.png"), dpi=130)
    plt.close(fig)

    prod = results["models"].get("rf_production")
    if prod:
        cm = {(c["true"], c["predicted"]): c["count"] for c in prod["confusion"]}
        grid = [[cm.get((t, p), 0) for p in CLASSES] for t in CLASSES]
        norm = [[v / max(sum(row), 1) for v in row] for row in grid]
        fig, ax = plt.subplots(figsize=(5.5, 4.5))
        im = ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
        for i, row in enumerate(grid):
            for j, v in enumerate(row):
                ax.text(j, i, f"{v}\n{norm[i][j]:.1%}", ha="center", va="center", fontsize=8,
                        color="white" if norm[i][j] > 0.5 else "black")
        ax.set_xticks(range(len(CLASSES)))
        ax.set_xticklabels(CLASSES)
        ax.set_yticks(range(len(CLASSES)))
        ax.set_yticklabels(CLASSES)
        ax.set_xlabel("Predicted")
        ax.set_ylabel("True")
        ax.set_title("rf_production confusion matrix (row-normalised)")
        fig.colorbar(im, ax=ax, fraction=0.046)
        fig.tight_layout()
        fig.savefig(os.path.join(out_dir, "confusion_rf_production.png"), dpi=130)
        plt.close(fig)


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True, help="dataset CSV, glob or directory")
    ap.add_argument("--dataset", default="auto", choices=["auto", "ton_iot", "ciciot2023"])
    ap.add_argument("--out", default="reports/evaluation")
    ap.add_argument("--max-rows", type=int, default=10_000_000,
                    help="stratified cap (the default keeps the natural class mix)")
    ap.add_argument("--models", default=",".join(MODEL_NAMES),
                    help="comma-separated subset of: " + ", ".join(MODEL_NAMES))
    ap.add_argument("--driver-memory", default="4g")
    a = ap.parse_args()
    selected = [m.strip() for m in a.models.split(",") if m.strip()]
    unknown = set(selected) - set(MODEL_NAMES)
    if unknown:
        ap.error(f"unknown model(s): {', '.join(sorted(unknown))}")

    os.makedirs(a.out, exist_ok=True)
    spark = (SparkSession.builder.master("local[*]").appName("iot-ids-evaluate")
             .config("spark.driver.memory", a.driver_memory)
             .config("spark.sql.session.timeZone", "UTC")
             .config("spark.sql.shuffle.partitions", "8")
             .config("spark.ui.enabled", "false")
             .getOrCreate())
    spark.sparkContext.setLogLevel("ERROR")

    with tempfile.TemporaryDirectory() as tmp:
        jsonl = os.path.join(tmp, "events.jsonl")
        n_rows = csv_to_jsonl(a.file, a.dataset, jsonl)
        print(f"converted {n_rows} rows from {a.file}")

        df, counts = train_model.load_data(spark, "jsonl", jsonl, 0, a.max_rows)
        train, test = df.randomSplit([0.8, 0.2], seed=42)
        train, test = train.cache(), test.cache()
        n_train, n_test = train.count(), test.count()
        results = {"dataset_file": os.path.basename(a.file.rstrip("/")), "rows": n_rows,
                   "class_counts": counts, "train_rows": n_train, "test_rows": n_test,
                   "test_distribution": class_distribution(test), "models": {}}

        models = candidate_models()
        for name in selected:
            pipeline = models[name]
            print(f"training {name} ...", flush=True)
            t0 = time.time()
            model = pipeline.fit(train)
            train_s = round(time.time() - t0, 1)
            metrics, per_class, confusion = train_model.evaluate(model, test)
            entry = {"metrics": metrics, "per_class": per_class, "confusion": confusion,
                     "macro_f1": macro_f1(per_class),
                     "train_seconds": train_s, "scoring_rows_per_s": scoring_rate(model, test, n_test)}
            last = model.stages[-1]
            if hasattr(last, "featureImportances"):
                cols = model.stages[-2].getInputCols()
                entry["feature_importance"] = sorted(
                    zip(cols, last.featureImportances.toArray().tolist()), key=lambda kv: -kv[1])
            results["models"][name] = entry
            print(f"  {name}: acc={metrics['accuracy']} f1={metrics['f1']} macro_f1={entry['macro_f1']} "
                  f"({train_s}s)", flush=True)

    with open(os.path.join(a.out, "results.json"), "w") as fh:
        json.dump(results, fh, indent=2)
    write_markdown(results, os.path.join(a.out, "results.md"))
    write_plots(results, a.out)
    spark.stop()
    print(f"wrote {a.out}/results.json and results.md")


if __name__ == "__main__":
    main()
