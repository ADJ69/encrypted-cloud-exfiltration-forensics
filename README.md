# Forensic Analysis of Encrypted Cloud-Based Data Exfiltration Using Network Traffic Metadata

## Overview

This project focuses on identifying potentially suspicious activity in encrypted network traffic using network metadata and machine learning.

The main objective is to investigate encrypted network communications without inspecting the actual payload contents. The project uses Zeek to extract network connection metadata and applies the Isolation Forest algorithm to identify anomalous network flows.

## Objectives

- Capture network traffic using Windows Packet Monitor (Pktmon).
- Analyze captured traffic using Zeek Network Security Monitor.
- Extract network connection metadata from Zeek logs.
- Perform feature engineering on network traffic attributes.
- Apply Isolation Forest for anomaly detection.
- Evaluate detection performance using classification metrics.

## System Architecture

```text
Network Traffic
      |
      v
Windows Packet Monitor (Pktmon)
      |
      v
PCAPNG / PCAP Capture
      |
      v
Zeek Network Security Monitor
      |
      v
Connection Logs (conn.log)
      |
      v
Feature Extraction
      |
      v
Feature Engineering
      |
      v
Isolation Forest Model
      |
      v
Anomaly Detection
      |
      v
Performance Evaluation
```

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Implementation |
| Zeek | Network traffic analysis |
| Windows Pktmon | Packet capture |
| Pandas | Data processing |
| NumPy | Numerical operations |
| Scikit-learn | Machine learning |
| Matplotlib | Visualization |
| Isolation Forest | Anomaly detection |

## Features Extracted

The implementation uses eight network-flow features:

1. Duration
2. Originator bytes
3. Responder bytes
4. Originator packets
5. Responder packets
6. Byte ratio
7. Flow rate
8. Upload intensity

Derived features:

- **Byte Ratio:** Originator bytes divided by responder bytes plus one.
- **Flow Rate:** Originator bytes divided by connection duration plus a small constant.
- **Upload Intensity:** Originator bytes divided by originator packets plus one.

## Machine Learning Approach

The project uses the Isolation Forest algorithm, an unsupervised anomaly detection technique.

The model is trained using normal network traffic. It then evaluates the combined dataset and identifies flows that deviate from the learned normal traffic patterns.

The implementation uses:

- Algorithm: Isolation Forest
- Contamination: 0.05
- Random State: 42

## Experimental Results

The current experimental classification report produced the following results:

| Metric | Normal Traffic | Anomaly Traffic |
|---|---:|---:|
| Precision | 0.99 | 0.01 |
| Recall | 0.95 | 0.07 |
| F1-score | 0.97 | 0.02 |

**Overall accuracy: 94%**

The results indicate that the model performs better at identifying normal traffic than anomalous traffic. The anomaly class has low precision and recall, highlighting the challenges associated with imbalanced network traffic data.

The high-volume encrypted HTTPS transfer scenario is treated as a simulated traffic scenario; it is not independently confirmed malicious data exfiltration.

## Repository Structure

```text
encrypted-cloud-exfiltration-forensics/
│
├── src/
│   └── detect_exfil.py
│
├── results/
│   ├── confusion_matrix.png
│   └── classification_report.txt
│
├── requirements.txt
└── README.md
```

## Installation

Clone the repository:

```bash
git clone https://github.com/ADJ69/encrypted-cloud-exfiltration-forensics.git
```

Navigate to the project directory:

```bash
cd encrypted-cloud-exfiltration-forensics
```

Install the dependencies:

```bash
pip install -r requirements.txt
```

## Execution

The detection script requires two Zeek connection log files:

- `conn_normal.log`
- `conn_exfil.log`

Place these files in the project working directory, then execute:

```bash
python src/detect_exfil.py
```

The script processes the logs, extracts network features, trains the Isolation Forest model, generates predictions, and displays evaluation metrics and a scatter plot.

The original experimental results are provided in the `results/` directory.

## Limitations

- The dataset contains an imbalanced distribution of normal and anomalous traffic.
- The current model has low anomaly detection recall.
- Anomaly detection does not independently establish malicious intent.
- Encrypted payload contents are not inspected.
- Model performance depends on feature selection and dataset characteristics.

## Future Scope

- Improve anomaly detection precision and recall.
- Evaluate additional machine learning algorithms.
- Expand the dataset with more traffic scenarios.
- Incorporate additional TLS and temporal network metadata.
- Evaluate against confirmed upload-based data exfiltration scenarios.
- Develop a more comprehensive network forensic analysis pipeline.

## Author

**Cybersecurity Project**

Forensic Analysis of Encrypted Cloud-Based Data Exfiltration Using Network Traffic Metadata.
