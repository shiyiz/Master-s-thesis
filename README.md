# UIA-IOT-IDS: IoT network-intrusion and sensor-anomaly datasets

These are the data, code and results from a physical smart-home testbed. The testbed has a Raspberry Pi 3 gateway, five ESP8266 + DHT22 sensor nodes, a PySense board and three Kali Linux attacker VMs.

| Folder | Release | Contents |
|---|---|---|
| [`v2/`](v2/) | **current** (Dec 2026) | Corrected extractor and re-collected classes, cleaned flows (54 classes, 2,856,638 rows), leakage-free train/test split, training scripts and all results. Start with [`v2/README.md`](v2/README.md). |
| [`v1/`](v1/) | first release | The original files, unchanged (`Training_Scripts/`, `UIA_IOT_IDS/`). `UIA_IOT_IDS/dataset/IDS_Dataset/Balanced/` was produced with SMOTE **before** the train/test split, so it should not be used for evaluation. |

**Main differences** (details in `v2/README.md`):
- **ACK flag:** parsed correctly in v2.
- **Flag features:** binary 0/1 in v2.
- **Protocol labels:** UDP floods are recorded as UDP and GRE floods as GRE.
- **Re-collected classes:** Web-based attacks, FTP/HTTP brute force, fragmentation, GRE and recon.
- **Duplicates:** exact duplicate rows are removed.
- **Train/test split:** the split is made before SMOTE, and the test set contains real rows only.

Licence: CC BY 4.0. Mendeley Data record: <https://doi.org/10.17632/h23z8f9h3y.2>
