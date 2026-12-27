import os
import pandas as pd
import numpy as np

# --- Configuration ---
DATASET_DIR = "dataset"   # Folder with all .pcap.csv files
RESULTS_DIR = "results"   # Output folder for reports

os.makedirs(RESULTS_DIR, exist_ok=True)

# Find all CSV files
all_csvs = [os.path.join(DATASET_DIR, f) for f in os.listdir(DATASET_DIR) if f.endswith(".pcap.csv")]
if not all_csvs:
    print("❌ No .pcap.csv files found in dataset folder. Please add them first.")
    exit()

# Select one benign file
BENIGN_FILE = next((f for f in all_csvs if "Benign" in f), all_csvs[0])
ANOMALY_FILES = [f for f in all_csvs if f != BENIGN_FILE]

print(f"✅ Using benign baseline: {os.path.basename(BENIGN_FILE)}")

def summarize_csv(file_path):
    """Reads a .pcap.csv file and summarizes numeric feature statistics."""
    try:
        df = pd.read_csv(file_path)
        df = df.select_dtypes(include=[np.number])  # Only numeric columns
        if df.empty:
            print(f"⚠ No numeric columns in {file_path}")
            return None

        summary = df.describe().T
        summary["unique"] = df.nunique()
        summary["missing_%"] = df.isnull().mean() * 100
        summary = summary[["count", "mean", "std", "min", "max", "unique", "missing_%"]]
        return summary
    except Exception as e:
        print(f"⚠ Error processing {file_path}: {e}")
        return None

def compare_datasets(benign_summary, anomaly_summary, benign_name, anomaly_name):
    """Compares numeric statistics between benign and anomaly CSVs."""
    common_cols = benign_summary.index.intersection(anomaly_summary.index)
    comparison = pd.DataFrame(index=common_cols)
    for stat in ["mean", "std", "min", "max"]:
        comparison[f"{stat}_diff"] = anomaly_summary.loc[common_cols, stat] - benign_summary.loc[common_cols, stat]

    comparison["abs_mean_diff"] = comparison["mean_diff"].abs()
    comparison["significant_change"] = comparison["abs_mean_diff"] > benign_summary.loc[common_cols, "std"]

    # Save results
    result_path = os.path.join(RESULTS_DIR, f"compare_{anomaly_name}.csv")
    comparison.to_csv(result_path)
    print(f"✅ Saved comparison: {result_path}")

if __name__ == "__main__":
    benign_name = os.path.basename(BENIGN_FILE).replace(".pcap.csv", "")
    benign_summary = summarize_csv(BENIGN_FILE)

    if benign_summary is None:
        print("❌ Could not read benign file properly. Exiting.")
        exit()

    for anomaly_file in ANOMALY_FILES:
        anomaly_name = os.path.basename(anomaly_file).replace(".pcap.csv", "")
        print(f"\n🔍 Comparing with: {anomaly_name}")
        anomaly_summary = summarize_csv(anomaly_file)

        if anomaly_summary is not None:
            compare_datasets(benign_summary, anomaly_summary, benign_name, anomaly_name)
             