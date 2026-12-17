"""
prepared_loader.py — shared data loader for all v2 training scripts
====================================================================
Reads the leakage-free train/test split (IDS_Dataset/Prepared):

    prepared/train.csv        balanced (SMOTE/undersample applied to train ONLY)
    prepared/test.csv         real held-out rows, no synthetic samples
    prepared/meta.json        feature list + class list
    prepared/scaler.pkl       StandardScaler fitted on train only
    prepared/label_encoder.pkl

Rules enforced here (so the training scripts don't break them):
  * NO train_test_split, NO SMOTE, NO scaler fitted on test.
  * Any re-scaling (e.g. after log-transform / feature engineering for the
    few-shot scripts) is fitted on TRAIN only and applied to test.

Label modes
  fine    : labels as in the prepared split (54 classes; Benign device files already
            merged into "Benign", Benign_SSH / Benign_Grafana kept)
  coarse  : 10 major categories via COARSE_MAP
  binary  : Benign vs Attack
"""

import os, json
import numpy as np
import pandas as pd

# ── Fine-grained → coarse mapping (same as the original scripts) ─────────
COARSE_MAP = {
    'Benign': 'Benign', 'Benign_SSH': 'Benign', 'Benign_Grafana': 'Benign',
    'DoS_SYN_Flood': 'DoS', 'DoS_TCP_Flood': 'DoS', 'DoS_UDP_Flood': 'DoS',
    'DoS_ICMP_Flood': 'DoS', 'DoS_PSHACK_Flood': 'DoS', 'DoS_RSTFIN_Flood': 'DoS',
    'DDoS_SYN_Flood': 'DDoS', 'DDoS_TCP_Flood': 'DDoS', 'DDoS_UDP_Flood': 'DDoS',
    'DDoS_ICMP_Flood': 'DDoS', 'DDoS_PSHACK_Flood': 'DDoS', 'DDoS_RSTFIN_Flood': 'DDoS',
    'DDoS_ACK_Fragmentation': 'DDoS', 'DDoS_UDP_Fragmentation': 'DDoS',
    'Mirai_UDPPlain': 'Mirai', 'Mirai_GREIP_Flood': 'Mirai',
    'Mirai_Greeth_Flood': 'Mirai', 'Backdoor_C2_Mirai': 'Mirai',
    'BruteForce_Telnet': 'BruteForce', 'BruteForce_SSH': 'BruteForce',
    'BruteForce_FTP': 'BruteForce', 'BruteForce_HTTP': 'BruteForce',
    'Recon_Nmap_SYN': 'Recon', 'Recon_Nmap_Service': 'Recon', 'Recon_Nmap_OS': 'Recon',
    'Recon_VulScan': 'Recon', 'Recon_Ping': 'Recon', 'Recon_Masscan': 'Recon',
    'Recon_Web': 'Recon',
    'Spoofing_SSH': 'Spoofing', 'Spoofing_FTP': 'Spoofing', 'Spoofing_Telnet': 'Spoofing',
    'Spoofing_HTTP_Alt': 'Spoofing', 'Spoofing_Flask': 'Spoofing', 'Spoofing_HTTP': 'Spoofing',
    'Spoofing_Sensor_Scapy': 'Spoofing', 'Spoofing_MitM_ARP_Scapy': 'Spoofing',
    'Web_SQLi': 'Web_Based', 'Web_CmdInjection': 'Web_Based', 'Web_XSS': 'Web_Based',
    'Web_Traversal': 'Web_Based', 'Web_FileUpload': 'Web_Based',
    'Web_ConfigTamper': 'Web_Based', 'Web_Firmware': 'Web_Based', 'Web_UserEnum': 'Web_Based',
    'FalseDataInjection_Sensor': 'False_Data_Injection',
    'FalseDataInjection_Replay': 'False_Data_Injection',
    'Replay_Sensor_Scapy': 'False_Data_Injection',
    'Backdoor_ReverseShell': 'Backdoor', 'Backdoor_Exfiltration': 'Backdoor',
    'Backdoor_C2Beacon': 'Backdoor',
}
BENIGN_CLASSES = {'Benign', 'Benign_SSH', 'Benign_Grafana'}

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # v2/ repo root
DEFAULT_PREPARED = os.path.join(_REPO, "UIA_IOT_IDS", "dataset", "IDS_Dataset", "Prepared")
DEFAULT_RESULTS  = os.path.join(_REPO, "results", "IDS")


def _read_meta(prepared_dir):
    with open(os.path.join(prepared_dir, 'meta.json'), encoding='utf-8') as f:
        return json.load(f)


def _find_label_col(cols):
    for c in ('label', 'Label', 'y', 'class'):
        if c in cols:
            return c
    raise ValueError(f'No label column found in {list(cols)[:10]}...')


def _merge_parts(path):
    """GitHub copy: train.csv / test.csv are stored as <name>_partNN.csv (<100 MB each).
    If the full file is missing, rebuild it once from the parts."""
    if os.path.exists(path):
        return
    import glob
    stem = os.path.splitext(path)[0]
    parts = sorted(glob.glob(stem + '_part*.csv'))
    if not parts:
        raise FileNotFoundError(f'{path} not found and no {os.path.basename(stem)}_partNN.csv parts')
    print(f'  merging {len(parts)} parts -> {os.path.basename(path)}')
    with open(path, 'w', encoding='utf-8', newline='') as out:
        for i, p in enumerate(parts):
            with open(p, encoding='utf-8', newline='') as f:
                header = f.readline()
                if i == 0:
                    out.write(header)
                for line in f:
                    out.write(line)


def _read_split(path, features, max_rows=None, seed=42):
    _merge_parts(path)
    head = pd.read_csv(path, nrows=0).columns
    lab = _find_label_col(head)
    feats = [f for f in features if f in head]
    missing = [f for f in features if f not in head]
    if missing:
        print(f'  WARNING: {len(missing)} meta features not in {os.path.basename(path)}: {missing}')
    dtypes = {f: np.float32 for f in feats}
    df = pd.read_csv(path, usecols=feats + [lab], dtype=dtypes, low_memory=False)
    if max_rows and len(df) > max_rows:
        # stratified subsample (for quick dry-runs only)
        frac = max_rows / len(df)
        rng = np.random.default_rng(seed)
        keep = []
        for _, idx in df.groupby(lab).indices.items():
            keep.append(rng.choice(idx, max(1, int(round(len(idx) * frac))), replace=False))
        df = df.iloc[np.sort(np.concatenate(keep))]
    return df[feats], df[lab], feats


def _decode_labels(y, classes):
    """Labels may be stored as strings or as label-encoded ints."""
    if pd.api.types.is_numeric_dtype(y):
        return np.asarray(classes)[y.astype(int).values]
    return y.astype(str).values


def map_labels(labels, mode):
    if mode == 'fine':
        return labels
    if mode == 'coarse':
        out = pd.Series(labels).map(COARSE_MAP)
        if out.isna().any():
            raise ValueError(f'Unmapped labels: {sorted(set(pd.Series(labels)[out.isna()]))}')
        return out.values
    if mode == 'binary':
        return np.where(np.isin(labels, list(BENIGN_CLASSES)), 'Benign', 'Attack')
    raise ValueError(mode)


def _looks_scaled(X):
    m = np.nanmean(X, axis=0)
    s = np.nanstd(X, axis=0)
    return float(np.median(np.abs(m))) < 0.5 and float(np.median(s)) < 3.0


def load_prepared(prepared_dir=DEFAULT_PREPARED, label_mode='fine', drop_port=False,
                  raw_transform=None, max_rows=None, verbose=True):
    """
    Returns dict with X_train, y_train (str), X_test, y_test (str), features, scaled(bool).

    raw_transform: optional callable(df_raw) -> df.  If given, data are brought
        back to the RAW feature scale (inverse of scaler.pkl when train.csv is
        stored scaled), the callable is applied (log1p / engineered features),
        then a NEW StandardScaler is fitted on TRAIN ONLY and applied to test.
    """
    from sklearn.preprocessing import StandardScaler
    meta = _read_meta(prepared_dir)
    classes, features = meta['classes'], meta['features']

    if verbose:
        print(f'[DATA] {prepared_dir}')
    Xtr_df, ytr_raw, feats = _read_split(os.path.join(prepared_dir, 'train.csv'), features, max_rows)
    Xte_df, yte_raw, _     = _read_split(os.path.join(prepared_dir, 'test.csv'),  features, max_rows)
    ytr = _decode_labels(ytr_raw, classes)
    yte = _decode_labels(yte_raw, classes)

    # meta.json says whether train/test are physical units or StandardScaler
    # output; guess only if absent
    units = str(meta.get('units', '')).lower()
    if units.startswith('physical'):
        scaled = False
    elif units:
        scaled = True
    else:
        scaled = _looks_scaled(Xtr_df.values)
    if verbose:
        print(f'  train {len(Xtr_df):,} rows | test {len(Xte_df):,} rows | '
              f'{len(feats)} features | stored {"SCALED" if scaled else "RAW"}')

    if raw_transform is not None:
        if scaled:
            import joblib
            sc = joblib.load(os.path.join(prepared_dir, 'scaler.pkl'))
            order = list(getattr(sc, 'feature_names_in_', features))
            if list(order) != list(feats):
                Xtr_df, Xte_df = Xtr_df.reindex(columns=order), Xte_df.reindex(columns=order)
            Xtr_df = pd.DataFrame(sc.inverse_transform(Xtr_df.values.astype(np.float64)), columns=order)
            Xte_df = pd.DataFrame(sc.inverse_transform(Xte_df.values.astype(np.float64)), columns=order)
            # undo tiny negative float noise on count-like features
            Xtr_df = Xtr_df.round(9); Xte_df = Xte_df.round(9)
        if drop_port:
            Xtr_df = Xtr_df.drop(columns=['dst_port'], errors='ignore')
            Xte_df = Xte_df.drop(columns=['dst_port'], errors='ignore')
        Xtr_df = raw_transform(Xtr_df.copy())
        Xte_df = raw_transform(Xte_df.copy())
        for d in (Xtr_df, Xte_df):
            d.replace([np.inf, -np.inf], np.nan, inplace=True)
        Xtr_df = Xtr_df.apply(pd.to_numeric, errors='coerce').fillna(0)
        Xte_df = Xte_df.apply(pd.to_numeric, errors='coerce').fillna(0)[Xtr_df.columns]
        const = Xtr_df.columns[Xtr_df.std() == 0].tolist()   # decided on TRAIN only
        if const:
            if verbose: print(f'  dropping {len(const)} constant (in train) features: {const}')
            Xtr_df = Xtr_df.drop(columns=const); Xte_df = Xte_df.drop(columns=const)
        sc2 = StandardScaler().fit(Xtr_df.values.astype(np.float64))   # TRAIN ONLY
        X_train = sc2.transform(Xtr_df.values.astype(np.float64)).astype(np.float32)
        X_test  = sc2.transform(Xte_df.values.astype(np.float64)).astype(np.float32)
        feats = list(Xtr_df.columns)
        scaled = True
    else:
        if drop_port and 'dst_port' in feats:
            Xtr_df = Xtr_df.drop(columns=['dst_port']); Xte_df = Xte_df.drop(columns=['dst_port'])
            feats = [f for f in feats if f != 'dst_port']
        X_train = np.nan_to_num(Xtr_df.values.astype(np.float32), posinf=0, neginf=0)
        X_test  = np.nan_to_num(Xte_df.values.astype(np.float32), posinf=0, neginf=0)

    ytr, yte = map_labels(ytr, label_mode), map_labels(yte, label_mode)
    if verbose:
        print(f'  label_mode={label_mode}: {len(set(ytr))} train classes / '
              f'{len(set(yte))} test classes | drop_port={drop_port}')
    return dict(X_train=X_train, y_train=np.asarray(ytr), X_test=X_test,
                y_test=np.asarray(yte), features=feats, scaled=scaled, meta=meta)
