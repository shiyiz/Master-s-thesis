# UIA-IOT-IDS v2: IoT network-intrusion and sensor-anomaly datasets

This folder is the updated (v2) release of the data, code and results from a physical smart-home testbed. The testbed has a Raspberry Pi 3 gateway, five ESP8266 + DHT22 sensor nodes, a PySense board and three Kali Linux attacker VMs.

It contains two datasets:
- **IDS_Dataset**: labelled network flows in 54 classes. There are 51 attack sub-types in 9 categories, plus 3 benign traffic types.
- **AD_Dataset**: temperature and humidity time series from 5 benign nodes and 4 anomalous devices.


## What changed from v1

| | v1 (`../v1/`) | v2 (this folder) |
|---|---|---|
| Flow extractor | `network_extractor.py` | `network_extractor_v2.py` |
| ACK flag | stripped (ack_flag_number and ack_count were constant) | parsed |
| Flag features | packet counts | binary 0/1, as in CIC-IoT-2023 |
| UDP floods | some recorded as TCP (Protocol_Type 6) | Protocol_Type 17 |
| GRE floods | recorded as UDP | Protocol_Type 47 |
| Re-collected classes | — | Web-based (8), BruteForce_FTP/HTTP, DDoS fragmentation (2), Mirai GRE (2), Recon_VulScan, and in Dec 2026 Recon_Nmap_OS, Recon_Nmap_Service and Recon_Web |
| Duplicates | exact duplicate rows present | removed |
| Training set | `Balanced/`: SMOTE applied **before** the train/test split (test rows leak into training) | `Prepared/`: stratified 80/20 split **first**, then SMOTE and under-sampling on the training set only. The test set has real rows only |
| Synthetic rows | fractional values | mapped back to valid physical values (flags 0/1, integer counts, non-negative rates) |

## IDS_Dataset

### Original

There is one file per capture session. The `label` column holds one of the 54 class strings. A class may span several files, for example the Benign device files per collection period, or the vm1 and vm2 brute-force files. Each file has 74 columns:

- **6 identifier fields:** timestamp, src_ip, src_port, dst_ip, dst_port, service. These are for labelling and grouping, not for model input. The exception is dst_port, which the models use.
- **67 flow features:** the 69 features of v1 without Tot_size and flow_packets_s.
- **label.**

| Category | Classes | Rows |
|---|---|---|
| Benign | 3 | 1,095,967 |
| Recon | 7 | 242,022 |
| DoS | 6 | 185,632 |
| DDoS | 8 | 343,991 |
| BruteForce | 4 | 123,947 |
| Web-Based | 8 | 252,603 |
| Mirai (Mirai-style hping3 floods) | 3 | 170,579 |
| Spoofing | 8 | 171,114 |
| False_Data_Injection | 3 | 244,960 |
| Backdoor | 4 | 25,823 |
| **Total** | **54** | **2,856,638** |

Per-class counts are in `class_counts_original.csv`. Note that some label strings differ from their file names:
- `Spoofing/MitM_ARP_Scapy.csv` holds the label `Spoofing_MitM_ARP_Scapy`.
- `Backdoor/C2_Beacon*.csv` holds `Backdoor_C2_Mirai`.
- `False_Data_Injection/FalseDataInjection_VM2/VM3.csv` holds `FalseDataInjection_Replay`.

### Prepared (input of every model)

Data prepared by these steps:
1. Drop the identifier fields, keeping dst_port.
2. Drop all-zero rows.
3. Split 80/20, stratified by label.
4. Drop features that are constant in the training set (SMTP, ARP, IPv, LLC).
5. Apply SMOTE (k = 5) and random under-sampling to the **training set only**, measuring distances in StandardScaler space.
6. Map the synthetic rows back to valid physical values.

The result has 64 features: **train 1,216,504 rows, test 571,328 rows** (real rows only). `class_counts.csv` gives the per-class counts.

## AD_Dataset

These are InfluxDB exports in long format: each row holds either a temperature or a humidity reading. The columns are timestamp, measurement, device_ip, device_name, location, humidity and temperature.

- **Benign nodes:** .115 bathroom (heater), .127 kitchen, .161 outdoor warehouse, .173 unused bedroom, .180 bedroom (heater). Node .180 stops on 30 March 2026.
- **Anomalous devices:** .231 heat-biased PySense board; .156 and .170 direct false-data injection; .181 replay of node .180.
- **Labels** are per device.
- **Evaluation window:** 1 March to 13 April 2026.
- **Node .181:** the files are raw. `lstm_anomaly_iot_v2.py` drops the data of .181 before 2026-04-03 21:40, which also removes the 33.5 h run of zero readings.

## Reproducing the results

Requirements: Python 3.10+, `pandas numpy scikit-learn xgboost torch matplotlib seaborn joblib`.

Run from `Training_Scripts/` (add `--gpu` to the XGBoost runs and use `--device cuda` if a GPU is available):

```
# XGBoost, 10 and 54 classes, without / with dst_port          -> ../results/IDS/benchmark*
python "XGBoost&Benchmark/benchmark_models_v2.py" --out ../results/IDS/benchmark
python "XGBoost&Benchmark/benchmark_models_v2.py" --keep_port --out ../results/IDS/benchmark_with_port

# Few-shot learning                                             -> ../results/IDS/{protonet,IDS_protonet,maml}
python ProtoNet/protonet_iot_v2.py --mode 54class --device cpu --out ../results/IDS/protonet
python ProtoNet/protonet_iot_v2.py --mode 54class --novel_set hard --device cpu --out ../results/IDS/protonet
python ProtoNet/IDS_protonet_v2.py --device cpu --out ../results/IDS/IDS_protonet
python MAML/maml_iot_v2.py --mode 54class --device cpu --out ../results/IDS/maml

# Evaluation and figures                                        -> ../results/IDS
python plot_fewshot.py --results ../results/IDS
python fewshot_eval.py --device cpu --results ../results/IDS
python plot_thesis_style.py --results ../results/IDS

# LSTM autoencoders + scoring                                   -> ../results/LSTM
python LSTM/lstm_anomaly_iot_v2.py
python LSTM/lstm_score_v2.py

# Sensor time series                                            -> ../results/Sensors
python Plot_Sensors/plot_sensors.py
```

- All paths are relative to this folder.
- The first run merges the train/test parts automatically.
- A CUDA GPU is used if PyTorch can see one.

See `results/RESULTS_SUMMARY.md` for the numbers.

## Known properties of the data

Read the results with these properties in mind:

- **Capture mode can act as a shortcut.** Benign TCP traffic is written as FIN/RST-terminated flows, while most attack traffic is written as fixed 10-packet windows. Window statistics such as Number therefore partly encode the capture mode.
- **dst_port identifies the class** for the spoofing, brute-force and backdoor sub-types. Results are reported both with and without it.
- **Masscan vs Nmap SYN.** Recon_Masscan and Recon_Nmap_SYN are both pure SYN scans, so they differ mainly in rate.
- **Backdoor classes.** Most Backdoor_ReverseShell, Exfiltration and C2Beacon flows are refused connection attempts (SYN → RST): the netcat receiver on the attacker VM was not always listening. The three classes are separable mainly by port (4444 / 9999 / 5555).
- **Scapy classes.** Spoofing_Sensor_Scapy, Spoofing_MitM_ARP_Scapy and Replay_Sensor_Scapy use the same Scapy template and differ mainly in their forged source address. The MitM class contains the injected TCP posts, not ARP packets.
- **DDoS_ACK_Fragmentation.** The extractor does not parse TCP headers inside IP fragments, so this class shows port 0 and no ACK flag.
- **Mirai-style and DDoS classes.** The Mirai-style classes are hping3 floods, and DDoS traffic comes from one attacker machine with random source addresses.

