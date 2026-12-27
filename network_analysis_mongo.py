import numpy as np
import pandas as pd
from pymongo import MongoClient

# --- Configuration ---
MONGO_URI = "mongodb://localhost:27017/"
SOURCE_DB = "local"                   # your source DB
SOURCE_COLLECTION = "F:\\CIC_2023"    # your existing collection
TARGET_DB = "network_results"         # results DB
TARGET_COLLECTION = "comparisons_stream"  # new collection for streaming results

BATCH_SIZE = 10000  # documents per batch — safe even with low RAM

# --- Connect to MongoDB ---
client = MongoClient(MONGO_URI)
source_collection = client[SOURCE_DB][SOURCE_COLLECTION]
target_collection = client[TARGET_DB][TARGET_COLLECTION]

print("✅ Connected to MongoDB successfully.")
target_collection.delete_many({})
print("🧹 Cleared previous comparison results.")

# --- Helper: update incremental stats ---
def update_stats(stats, df):
    """Incrementally update numeric stats for each batch."""
    df = df.select_dtypes(include=[np.number])
    if df.empty:
        return stats

    for col in df.columns:
        series = df[col].dropna()
        if series.empty:
            continue

        count = len(series)
        sum_ = series.sum()
        sumsq = (series ** 2).sum()
        min_ = series.min()
        max_ = series.max()

        if col not in stats:
            stats[col] = {
                "count": count,
                "sum": sum_,
                "sumsq": sumsq,
                "min": min_,
                "max": max_,
            }
        else:
            s = stats[col]
            s["count"] += count
            s["sum"] += sum_
            s["sumsq"] += sumsq
            s["min"] = min(s["min"], min_)
            s["max"] = max(s["max"], max_)
    return stats

def finalize_summary(stats):
    """Compute mean and std from accumulated sums."""
    summary = {}
    for col, s in stats.items():
        count = s["count"]
        mean = s["sum"] / count
        std = np.sqrt((s["sumsq"] / count) - (mean ** 2))
        summary[col] = {
            "count": count,
            "mean": mean,
            "std": std,
            "min": s["min"],
            "max": s["max"],
        }
    return pd.DataFrame(summary).T


def stream_summary(filter_query, label):
    """Stream data batch-by-batch and compute overall summary."""
    stats = {}
    cursor = source_collection.find(filter_query, {"_id": 0}).batch_size(BATCH_SIZE)

    processed = 0
    batch = []
    for doc in cursor:
        batch.append(doc)
        if len(batch) >= BATCH_SIZE:
            df = pd.DataFrame(batch)
            stats = update_stats(stats, df)
            processed += len(df)
            print(f"📦 Processed {processed} rows for {label}...")
            batch = []
    # last batch
    if batch:
        df = pd.DataFrame(batch)
        stats = update_stats(stats, df)
        processed += len(df)
        print(f"📦 Processed {processed} rows for {label} (final).")

    summary = finalize_summary(stats)
    print(f"✅ Completed summary for {label} with {len(summary)} numeric features.")
    return summary


def compare_summaries(benign_summary, anomaly_summary, benign_name, anomaly_name):
    """Compare two summaries and save results in MongoDB."""
    common_cols = benign_summary.index.intersection(anomaly_summary.index)
    comparison = pd.DataFrame(index=common_cols)

    for stat in ["mean", "std", "min", "max"]:
        comparison[f"{stat}_diff"] = anomaly_summary.loc[common_cols, stat] - benign_summary.loc[common_cols, stat]

    comparison["abs_mean_diff"] = comparison["mean_diff"].abs()
    comparison["significant_change"] = comparison["abs_mean_diff"] > benign_summary.loc[common_cols, "std"]

    result_data = {
        "benign_name": benign_name,
        "anomaly_name": anomaly_name,
        "results": comparison.reset_index().to_dict(orient="records")
    }
    target_collection.insert_one(result_data)
    print(f"✅ Stored comparison result in MongoDB → {anomaly_name}")


# --- MAIN EXECUTION ---
if __name__ == "__main__":
    print("🚀 Starting streaming comparison process...")

    # Adjust these filters based on your dataset
    benign_filter = {"HTTPS": 1}
    anomaly_filter = {"HTTPS": 0}

    benign_summary = stream_summary(benign_filter, "Benign")
    anomaly_summary = stream_summary(anomaly_filter, "Anomaly")

    compare_summaries(benign_summary, anomaly_summary, "Benign", "Anomaly")

    print("\n🎯 All results stored in MongoDB → DB: 'network_results', Collection: 'comparisons_stream'")
