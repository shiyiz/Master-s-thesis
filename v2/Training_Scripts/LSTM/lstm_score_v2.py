r"""
lstm_score_v2.py — re-score the trained LSTM autoencoders (no training)
=======================================================================
Loads the 5 per-sensor models saved by lstm_anomaly_iot_v2.py and evaluates the
anomaly sensors with BOTH scoring strategies, each with and without the replay
device (181), so every column of the paper's Table 3 uses one consistent method:

  min     : anomaly window score = minimum error over all 5 normal models
            (the original lstm_anomaly_iot.py, "Option A")
  closest : anomaly sensor scored only by the normal model whose sensor has the
            closest mean temperature (the method of plot.py / Table 3 caption)

Scalers, validation split and the p95 threshold are rebuilt exactly as in
training (StandardScaler on each normal sensor's full series, last 20 % = val).

Usage:
  python lstm_score_v2.py            # reads/writes results_v2\lstm
"""
import os, sys, json, argparse
import numpy as np
import pandas as pd
import torch
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, roc_auc_score, roc_curve)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lstm_anomaly_iot_v2 as L

REPLAY_IP = "192.168.1.181"


def errors_for(model, scaler, vals, bs):
    seqs = L.create_sequences(scaler.transform(vals).astype(np.float32), L.SEQUENCE_LENGTH)
    model.eval(); out = []
    with torch.no_grad():
        for i in range(0, len(seqs), bs):
            xb = torch.from_numpy(seqs[i:i + bs]).to(L.DEVICE)
            out.append(((xb - model(xb)) ** 2).mean(dim=(1, 2)).cpu().numpy())
    return np.concatenate(out)


def metrics(norm, anom, thr):
    y = np.r_[np.zeros(len(norm)), np.ones(len(anom))]; e = np.r_[norm, anom]
    p = (e > thr).astype(int)
    return dict(accuracy=accuracy_score(y, p), precision=precision_score(y, p, zero_division=0),
                recall=recall_score(y, p, zero_division=0), f1=f1_score(y, p, zero_division=0),
                auc_roc=roc_auc_score(y, e)), (y, e)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default=L.OUTPUT_DIR)
    ap.add_argument("--out", default=L.OUTPUT_DIR)
    ap.add_argument("--batch", type=int, default=8192)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    print(f"Device: {L.DEVICE}")
    normal_dfs, anomaly_dfs = L.load_all_sensors()

    models, scalers, tmeans, val_errs, norm_errs = {}, {}, {}, [], {}
    for ip, df in normal_dfs:
        vals = df[["temperature", "humidity"]].values.astype(np.float32)
        sc = StandardScaler().fit(vals)
        m = L.LSTMAutoencoder(2, L.LSTM_UNITS, L.ENCODING_DIM, L.SEQUENCE_LENGTH).to(L.DEVICE)
        m.load_state_dict(torch.load(os.path.join(a.models, f"lstm_{ip.replace('.', '_')}.pt"),
                                     map_location=L.DEVICE))
        models[ip], scalers[ip], tmeans[ip] = m, sc, float(df["temperature"].mean())
        n_val = max(L.SEQUENCE_LENGTH + 1, int(len(vals) * L.VALIDATION_SPLIT))
        val_errs.append(errors_for(m, sc, vals[-n_val:], a.batch))
        norm_errs[ip] = errors_for(m, sc, vals, a.batch)
        print(f"  NORMAL  {ip}  mean_temp={tmeans[ip]:.2f}  mean_err={norm_errs[ip].mean():.6f}")
    thr = float(np.percentile(np.concatenate(val_errs), L.THRESHOLD_PERCENTILE))
    print(f"Threshold (p{L.THRESHOLD_PERCENTILE} of normal validation errors): {thr:.6f}")

    anom = {"min": {}, "closest": {}}; closest_of = {}
    for ip, df in anomaly_dfs:
        vals = df[["temperature", "humidity"]].values.astype(np.float32)
        per = {n: errors_for(models[n], scalers[n], vals, a.batch) for n in models}
        anom["min"][ip] = np.min(np.stack(list(per.values())), axis=0)
        c = min(tmeans, key=lambda n: abs(tmeans[n] - df["temperature"].mean()))
        closest_of[ip] = c; anom["closest"][ip] = per[c]
        print(f"  ANOMALY {ip}  mean_temp={df['temperature'].mean():.2f}  closest model={c}")

    normal_all = np.concatenate(list(norm_errs.values()))
    rows, curves = [], {}
    for method in ("closest", "min"):
        for scope in ("all", "replay_excluded"):
            an = np.concatenate([e for ip, e in anom[method].items()
                                 if scope == "all" or ip != REPLAY_IP])
            m, curves[(method, scope)] = metrics(normal_all, an, thr)
            rows.append(dict(method=method, scope=scope, **m, threshold=thr))
    table = pd.DataFrame(rows)
    table.to_csv(os.path.join(a.out, "table3_metrics.csv"), index=False)
    print("\n" + table.round(4).to_string(index=False))

    ps = [dict(sensor=ip, type="normal", model=ip, n=len(e), median_err=float(np.median(e)),
               flagged_rate=float((e > thr).mean())) for ip, e in norm_errs.items()]
    for method in ("closest", "min"):
        ps += [dict(sensor=ip, type=f"anomaly ({method})",
                    model=closest_of[ip] if method == "closest" else "min of 5",
                    n=len(e), median_err=float(np.median(e)), flagged_rate=float((e > thr).mean()))
               for ip, e in anom[method].items()]
    pd.DataFrame(ps).to_csv(os.path.join(a.out, "per_sensor_scoring.csv"), index=False)
    print("\n" + pd.DataFrame(ps).round(4).to_string(index=False))

    # ROC (paper Fig. 3b) and per-sensor boxplot (Fig. 3a) for each method
    for method in ("closest", "min"):
        fig, ax = plt.subplots(figsize=(6.5, 5.5))
        for scope, lab, c in [("all", "All anomalies", "#E84855"),
                              ("replay_excluded", "Replay excluded", "#2E86AB")]:
            y, e = curves[(method, scope)]
            fpr, tpr, _ = roc_curve(y, e)
            ax.plot(fpr, tpr, color=c, lw=2, label=f"{lab} (AUC = {roc_auc_score(y, e):.3f})")
        ax.plot([0, 1], [0, 1], "k--", lw=1, alpha=0.5)
        ax.set_xlabel("False Positive Rate"); ax.set_ylabel("True Positive Rate")
        ax.set_title(f"ROC — LSTM Autoencoder ({method} model)", fontweight="bold")
        ax.legend(loc="lower right"); ax.grid(True, alpha=0.3)
        plt.tight_layout(); plt.savefig(os.path.join(a.out, f"roc_curve_{method}.png"), dpi=150, bbox_inches="tight")
        plt.close()
        L.plot_error_distribution(normal_all, np.concatenate(list(anom[method].values())), thr, a.out)
        os.replace(os.path.join(a.out, "reconstruction_errors.png"),
                   os.path.join(a.out, f"reconstruction_errors_{method}.png"))
        L.plot_per_sensor_boxplot(norm_errs, anom[method], thr, a.out)
        os.replace(os.path.join(a.out, "per_sensor_boxplot.png"),
                   os.path.join(a.out, f"per_sensor_boxplot_{method}.png"))
    print(f"\n[DONE] → {a.out}")


if __name__ == "__main__":
    main()
