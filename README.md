
# AI-Driven Automated Cybersecurity & IoT Network Threat Identification

An end-to-end, scalable **IoT Intrusion Detection System (IDS)** and cybersecurity analytics pipeline built with **Python**, **Scapy**, **MongoDB (`PyMongo`)**, and **Machine Learning / Deep Learning**. This project bridges real-time packet capture, high-throughput NoSQL document storage with compound indexing, and adaptive AI threat classification to detect evolving cyberattacks across distributed IoT and enterprise networks.

---

## Overview

Modern IoT and enterprise infrastructures generate massive volumes of heterogeneous, semi-structured network traffic that traditional signature-based firewalls and rigid relational databases struggle to store, preprocess, and analyze in real time. Furthermore, standalone AI security models face critical deployment hurdles—including **extreme class imbalance**, **adversarial evasion attacks**, **lack of explainability**, and **high query latency**.

This framework addresses these gaps through a unified pipeline:
1. **Packet & Flow Feature Extraction:** Captures live or PCAP traffic using `Scapy`/`PyShark` to extract packet-level and flow-level metrics.
2. **High-Speed MongoDB Data Lake & Feature Store:** Persists semi-structured traffic logs in MongoDB with targeted single-field and compound indexes for sub-millisecond retrieval and aggregation.
3. **Hybrid AI/ML Detection & XAI:** Trains interpretable supervised models (**Random Forest**, **XGBoost**) alongside sequential deep learning (**CNN**, **LSTM**) and unsupervised anomaly detectors (**Autoencoders**, **Isolation Forest**) for zero-day threat identification.

---

## System Architecture

```text
┌─────────────────────────────────────────────────────────────┐
│                IoT Devices / Network Layer                  │
└──────────────────────────────┬──────────────────────────────┘
                               │ Raw Packets / PCAPs
                               ▼
┌─────────────────────────────────────────────────────────────┐
│     Data Capture & Feature Extraction (Python + Scapy)      │
│  (Packet size, inter-arrival times, TCP flags, flow stats)  │
└──────────────────────────────┬──────────────────────────────┘
                               │ JSON / BSON Documents
                               ▼
┌─────────────────────────────────────────────────────────────┐
│         MongoDB Database (Data Lake & Feature Store)        │
│    • Compound Flow Indexes  • Time-Series Indexes           │
│    • Aggregation Pipelines  • Dynamic Document Updates      │
└──────────────────────────────┬──────────────────────────────┘
                               │ Preprocessed Feature Matrix
                               ▼
┌─────────────────────────────────────────────────────────────┐
│        AI / ML Threat Identification & XAI Engine           │
│  • Supervised: Random Forest / XGBoost / SVM                │
│  • Deep Learning: CNN / LSTM                                │
│  • Zero-Day Anomaly: Autoencoders / Isolation Forest        │
└──────────────────────────────┬──────────────────────────────┘
                               │ Real-Time Alerts & Metrics
                               ▼
┌─────────────────────────────────────────────────────────────┐
│       MongoDB Result Repository & Continuous Retraining     │
└─────────────────────────────────────────────────────────────┘
```
*(Architecture adapted from project design)*

---

## Key Features & Techniques

### 1. Multi-Paradigm AI/ML Threat Detection

| Category | Techniques | Cybersecurity Application |
| :--- | :--- | :--- |
| **Classical ML** | Random Forest, XGBoost, SVM, Naive Bayes, k-NN | Fast, interpretable intrusion classification & spam/phishing detection |
| **Deep Learning** | CNNs, RNNs (`LSTM` / `GRU`), DBNs | Spatial packet correlation & sequential time-series anomaly detection |
| **Unsupervised Learning** | Autoencoders, Isolation Forest, PCA, K-Means | Detecting novel **zero-day** and stealthy attacks without prior signatures |
| **Reinforcement & Generative AI** | Deep Q-Networks (DQN), Policy Gradient, GANs | Adaptive self-optimizing defense strategies & synthetic threat data generation |
| **Supporting Practices** | SMOTE Class Balancing, Feature Engineering, XAI | Resolving 99.99% normal vs. 0.01% attack skew & explaining model alerts |

### 2. MongoDB Optimization & Indexing
MongoDB serves simultaneously as the **Data Lake**, **Feature Store**, and **Result Repository**. To eliminate full collection scans during real-time packet lookup and model training, the pipeline implements targeted indexing strategies:
- **Compound Flow Index:** `{"src": 1, "dst": 1, "sport": 1, "dport": 1, "proto": 1}` for unique 5-tuple network flow identification.
- **Temporal Index:** `{"time": 1}` for rapid sliding-window time-based queries.
- **Protocol & Layer Index:** `{"layer": 1, "field": 1}` for per-protocol statistical aggregations.
- **Single-Field, Multikey, Text & Hashed Indexes:** Supports fast filtering, array-based tag lookups, log search, and sharded distribution.

---

## Benchmark Datasets Covered

- **Network & IoT Traffic:** `CIC-IoT 2023`, `Bot-IoT`, `TON_IoT`, `CICIDS2017 / 2020 / 2021`, `UNSW-NB15`, and `NSL-KDD`.
- **Malware & System-Level:** `DREBIN` (Android malware) and `EMBER` (PE file static analysis features).
- **Custom IoT Testbed:** Live packet capture via `Scapy` / `PyShark` from Raspberry Pi, Arduino, or virtualized IoT environments.

---

## Installation & Quick Start

### 1. Prerequisites
- Python 3.10+
- MongoDB Server running locally (`mongodb://localhost:27017/`) or MongoDB Atlas

### 2. Install Dependencies

```bash
pip install pymongo scapy pyshark pandas numpy scikit-learn xgboost tensorflow imbalanced-learn
```

### 3. MongoDB Feature Store & Indexing Setup

```python
from pymongo import MongoClient
import time

# Connect to MongoDB
client = MongoClient("mongodb://localhost:27017/")
db = client["cybersecurity_nids"]
traffic_col = db["network_flows"]

# Create Compound Index for 5-tuple flow identification & Time Index
traffic_col.create_index([
    ("src", 1), ("dst", 1), ("sport", 1), ("dport", 1), ("proto", 1)
])
traffic_col.create_index([("time", 1)])
traffic_col.create_index([("layer", 1), ("field", 1)])

print("MongoDB indexes created successfully.")
```

### 4. Query Performance Benchmark (With vs. Without Index)

```python
# Benchmark query latency before and after indexing
start = time.time()
collection.find_one({"roll": 49999})
print("Query time WITHOUT index:", time.time() - start)

collection.create_index("roll")

start = time.time()
collection.find_one({"roll": 49999})
print("Query time WITH index:", time.time() - start)
```

---

## Research Roadmap & Future Directions

- **Explainable AI (XAI):** Integrating **SHAP** and **LIME** into distributed IDS dashboards so SOC analysts understand *why* a specific packet flow was flagged.
- **Privacy-Preserving Federated Learning:** Training intrusion detection models collaboratively across distributed IoT nodes without centralizing sensitive raw traffic logs.
- **Adversarial Hardening:** Defending deep learning classifiers against gradient-based evasion perturbations using adversarial training.
- **Automated Continuous Learning:** Using MongoDB dynamic updates (`update_one`, `upsert`) and active learning loops to adapt to concept drift and emerging attack vectors.

---

## References & Academic Foundation

1. **Muheidat, F., Mallouh, M. A., Al-Saleh, O., Al-Khasawneh, O., & Tawalbeh, L. A. (2024).** *Applying AI and Machine Learning to Enhance Automated Cybersecurity and Network Threat Identification.* Procedia Computer Science, 251, 287–294. `DOI: 10.1016/j.procs.2024.11.112`
2. **Kaur, R., et al. (2023).** *Artificial intelligence for cybersecurity: Literature review and future research directions.* Information Fusion. `DOI: 10.1016/j.inffus.2023.101804`
3. **Sarker, I. H., et al. (2024).** *Explainable AI for cybersecurity automation, intelligence and trustworthiness in digital twin.* ICT Express.
4. **Al-Garadi, M. A., et al. (2020).** *A Survey of Machine and Deep Learning Methods for Internet of Things (IoT) Security.* IEEE Communications Surveys & Tutorials.

---

## Author

**Chintala Teja Manikanta**  


