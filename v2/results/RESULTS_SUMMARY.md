# Results summary (v2)

- `IDS/`: network-flow models (XGBoost, ProtoNet, MAML, IDS-ProtoNet), run on 2026-12-13.
- `LSTM/`: sensor-anomaly model.
- `Sensors/`: Fig. 2 and Fig. 3 of the data article (sensor time series).

Model weights are not included; they can be reproduced with the training scripts.

**Data.** The prepared split: 1,216,504 training rows and 571,328 test rows, 64 features, 54 classes.
- The data were split 80/20 (stratified, seed 42) **before** any resampling.
- SMOTE and random under-sampling were applied to the training set only.
- The test set contains only real rows.

---

## Sensor anomaly detection — LSTM autoencoder (`LSTM/`)

- One model per benign node, trained on benign readings only.
- Settings: sequence length 10, early stopping (patience 20), threshold τ = 0.0454 (95th percentile of the validation error).
- Each window is scored with the model of the node whose mean temperature is closest ("closest-model" scoring).
- Node .181 is cleaned before evaluation: data before 2026-04-03 21:40 are removed, which also removes the 33.5 h run of zero readings.

| Metric | All anomalous devices | Replay device (.181) excluded |
|---|---|---|
| Accuracy | 96.87 | 98.70 |
| Precision | 95.24 | 95.12 |
| Recall | 87.99 | 97.42 |
| F1 | 91.47 | 96.25 |
| AUC-ROC | 97.79 | 99.40 |

- Only 18.9 % of the windows of the replay device exceed the threshold. Its values copy those of node .180, so they cannot be separated by value alone.
- Results for min-over-models scoring are given alongside for comparison.

## Flow classification — XGBoost (`IDS/benchmark*/`)

Hyper-parameters: 500 trees, depth 7, learning rate 0.05, subsample and colsample 0.85.

| Task | Accuracy | Macro-F1 | Macro-Precision | Macro-Recall |
|---|---|---|---|---|
| 10 categories, with `dst_port` | 99.50 | 99.35 | 99.40 | 99.29 |
| 10 categories, without `dst_port` | 99.36 | 99.16 | 99.24 | 99.09 |
| 54 classes, with `dst_port` | 98.36 | 96.81 | 97.00 | 96.78 |
| 54 classes, without `dst_port` | 96.81 | 89.70 | 90.88 | 90.21 |

- **Dropping `dst_port`** lowers the 54-class macro-F1 by 7.1 points. Spoofing_Flask, for example, falls from 100 % to 6.5 %: the spoofing, brute-force and backdoor sub-types are defined by their target port.
- **Per-class F1** (54 classes, with port): 40 classes ≥ 97 %, 12 classes between 82 and 97 %, and 2 classes below 82 %:
  - Recon_Masscan (33.1 %): both Masscan and Nmap SYN are pure SYN scans, so most Masscan flows are classified as Recon_Nmap_SYN.
  - Spoofing_Sensor_Scapy (80.9 %).
- **Top features** (54 classes, with port): ece_flag_number, Min, Protocol_Type, ICMP, UDP, urg_count, bwd_packet_length_std, Magnitude, Header_Length, total_fwd_packets. ece_flag_number ranks first because the ECN probe of `nmap -O` (ECE + CWR flags) occurs only in Recon_Nmap_OS.

## Few-shot learning (`IDS/protonet/`, `IDS/maml/`)

**Novel classes** (held out from meta-training): DDoS_UDP_Fragmentation, DDoS_ICMP_Flood, DoS_RSTFIN_Flood, BruteForce_HTTP, Mirai_Greeth_Flood, Recon_Masscan, Spoofing_SSH, Web_XSS, Web_SQLi, FalseDataInjection_Replay.

**Protocol:**
- 5-way episodes, 400 test episodes, 95 % confidence intervals.
- The checkpoint is selected on novel-class rows of the **training** set; the test set is used only for the final evaluation.
- MAML: second-order, learning rate halved every 2,000 episodes.

| Model | 5-way 1-shot | 5-way 5-shot |
|---|---|---|
| ProtoNet | 94.28 ± 0.76 | 96.92 ± 0.49 |
| MAML | 91.33 ± 0.97 | 94.62 ± 0.71 |
| ProtoNet, hard novel set¹ | 84.18 ± 1.12 | 87.04 ± 1.00 |

¹ Hard novel set: DDoS_UDP_Fragmentation and Mirai_Greeth_Flood are replaced by Recon_Nmap_OS and Recon_Nmap_SYN. Per-class 5-shot F1: Recon_Masscan 67.7, Recon_Nmap_OS 85.7, Recon_Nmap_SYN 69.9.

## IDS protocol — 3 benign classes + 1 novel attack (`IDS/IDS_protonet/`)

| Metric | 1-shot | 5-shot |
|---|---|---|
| Episode accuracy | 98.65 ± 0.36 | 99.55 ± 0.11 |
| Attack detection rate (ADR) | 98.15 ± 0.71 | 98.98 ± 0.34 |
| False alarm rate (FAR) | 0.51 ± 0.23 | 0.16 ± 0.08 |

- 6 of the 10 novel attacks reach 100 % ADR.
- The lowest is Web_SQLi: 87.9 % (1-shot) and 91.6 % (5-shot).

## Contents of the folders

- `Sensors/`: sensor time series of the benign and the anomalous devices.
- `LSTM/`: training history, reconstruction errors, ROC curves, per-sensor box plots and metrics.
- `IDS/`: per task, the XGBoost confusion matrices, feature importance and per-class reports; few-shot learning curves and evaluations; detailed confusion matrices, class-distribution and metric plots (`thesis_plots/`); run logs (`logs/`).
