import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, classification_report

# ==============================
# 1. Load Zeek Log Safely
# ==============================

def load_zeek_log(file):
    columns = []
    with open(file, 'r') as f:
        for line in f:
            if line.startswith("#fields"):
                columns = line.strip().split("\t")[1:]
                break

    df = pd.read_csv(file, sep="\t", comment="#", names=columns)
    return df

print("Loading logs...")

try:
    normal = load_zeek_log("conn_normal.log")
    exfil = load_zeek_log("conn_exfil.log")
except Exception as e:
    print("Error loading logs:", e)
    exit()

normal["label"] = 0
exfil["label"] = 1

df = pd.concat([normal, exfil], ignore_index=True)

# ==============================
# 2. Safe Feature Extraction
# ==============================

def safe_numeric(col):
    return pd.to_numeric(col, errors="coerce").fillna(0)

df["duration"] = safe_numeric(df.get("duration", 0))
df["orig_bytes"] = safe_numeric(df.get("orig_bytes", 0))
df["resp_bytes"] = safe_numeric(df.get("resp_bytes", 0))
df["orig_pkts"] = safe_numeric(df.get("orig_pkts", 0))
df["resp_pkts"] = safe_numeric(df.get("resp_pkts", 0))

# Derived features
df["byte_ratio"] = df["orig_bytes"] / (df["resp_bytes"] + 1)
df["flow_rate"] = df["orig_bytes"] / (df["duration"] + 0.01)
df["upload_intensity"] = df["orig_bytes"] / (df["orig_pkts"] + 1)

feature_cols = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "byte_ratio",
    "flow_rate",
    "upload_intensity"
]

features = df[feature_cols]

# ==============================
# 3. Train Model
# ==============================

print("Training model...")

try:
    model = IsolationForest(contamination=0.05, random_state=42)
    model.fit(df[df["label"] == 0][feature_cols])
except Exception as e:
    print("Model training failed:", e)
    exit()

# Predict
df["anomaly"] = model.predict(features)
df["anomaly"] = df["anomaly"].map({1: 0, -1: 1})

# ==============================
# 4. Evaluation
# ==============================

print("\n=== Confusion Matrix ===")
cm = confusion_matrix(df["label"], df["anomaly"])
print(cm)

print("\n=== Classification Report ===")
print(classification_report(df["label"], df["anomaly"]))

# ==============================
# 5. Show Top Suspicious Flows
# ==============================

print("\nTop Suspicious Flows:")
print(
    df[df["anomaly"] == 1][
        ["duration", "orig_bytes", "resp_bytes"]
    ].head(10)
)

# ==============================
# 6. Simple Plot (SAFE)
# ==============================

plt.figure(figsize=(6, 4))

plt.scatter(
    df["duration"],
    df["orig_bytes"],
    c=df["anomaly"],
    cmap="coolwarm",
    alpha=0.5
)

plt.xlabel("Duration")
plt.ylabel("Outbound Bytes")
plt.title("Anomaly Detection")

plt.tight_layout()
plt.show()
