"""Print row counts and a peek at each Hudi Medallion table (Spark SQL)."""

from common import (BRONZE_PATH, GOLD_DEVICE_PATH, GOLD_TYPE_PATH, SILVER_PATH, get_spark,
                    table_exists)

spark = get_spark("iot-ids-lakehouse-summary")
for name, path in [("bronze", BRONZE_PATH), ("silver", SILVER_PATH),
                   ("gold_attacks_by_type", GOLD_TYPE_PATH), ("gold_attacks_by_device", GOLD_DEVICE_PATH)]:
    if not table_exists(path):
        print(f"{name}: (not created yet)")
        continue
    spark.read.format("hudi").load(path).createOrReplaceTempView(name)
    commits = spark.sql(f"SELECT COUNT(DISTINCT _hoodie_commit_time) c, COUNT(*) n FROM {name}").first()
    print(f"\n=== {name}: {commits['n']} rows, {commits['c']} Hudi commits ({path})")

spark.sql("""SELECT predicted_class, true_class, COUNT(*) n FROM silver
             GROUP BY 1, 2 ORDER BY 1, 3 DESC""").show(50, truncate=False)
spark.sql("""SELECT device_id, attack_type, SUM(event_count) attacks FROM gold_attacks_by_device
             GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 10""").show(truncate=False)
spark.stop()
