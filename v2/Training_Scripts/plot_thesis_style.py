"""
plot_thesis_style.py — the same figures as D:\\masterthesis\\test.py and testplot.py,
drawn for the v2 results
====================================================================================
Plot functions are taken from your earlier scripts (same layout, colours, sizes):

  testplot.py  pie()                          → pie_<split>.png       (class distribution)
  test.py      plot_metrics_comparison()      → metrics_comparison_*.png
  test.py      plot_confusion_matrices()      → confusion_matrices_*.png
  test.py      plot_detailed_confusion_matrix → confusion_matrix_detailed_*.png
  test.py      plot_feature_importance()      → feature_importance.png

Inputs (whatever exists is used, missing parts are skipped):
  results_v2\\benchmark\\<mode>\\{metrics.json, XGBoost_confusion.csv, XGBoost_per_class.csv}
  results_v2\\benchmark_with_port\\...         (same)
  results_v2\\logs\\01_benchmark.log            (train class counts for the pie)
  results_v2\\{protonet,maml,IDS_protonet}\\eval_*.json   (from fewshot_eval.py)

Output: results_v2\\thesis_plots\\

Usage:
  python plot_thesis_style.py [--results "...\\results_v2"]
"""
import os, re, sys, json, glob, argparse
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
from matplotlib.colors import LinearSegmentedColormap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from prepared_loader import DEFAULT_RESULTS, BENIGN_CLASSES
except Exception:
    DEFAULT_RESULTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results", "IDS")
    BENIGN_CLASSES = {'Benign', 'Benign_SSH', 'Benign_Grafana'}

OUT = None

# ───────────────────────── testplot.py: pie ─────────────────────────
PASTELS = ["#E07A6E", "#EFA866", "#E8C75C", "#8FCB7E",
           "#6FC4B5", "#6BA3D6", "#8E7FC9", "#D177AE"]
SMOOTH = LinearSegmentedColormap.from_list("soft", PASTELS)
WEDGE_LABEL_MIN_PCT = 3.0


def pie(name, counts, fname, use_side=True):
    items = sorted(counts.items(), key=lambda x: x[1], reverse=True)
    labels = [k for k, _ in items]
    vals = [v for _, v in items]
    total = sum(vals); n = len(vals)
    colors = PASTELS[:n] if n <= len(PASTELS) else [SMOOTH(i / (n - 1)) for i in range(n)]
    if use_side:
        fig, ax = plt.subplots(figsize=(13, 8))
        wedge_labels = [f"{l}\n{v:,} ({v/total*100:.1f}%)" if v / total * 100 >= WEDGE_LABEL_MIN_PCT else ""
                        for l, v in zip(labels, vals)]
        ax.pie(vals, colors=colors, startangle=140, counterclock=False,
               labels=wedge_labels, labeldistance=1.12,
               textprops=dict(fontsize=9, color="#333"),
               wedgeprops=dict(edgecolor="white", linewidth=1.4))
        leg = [f"{l}  ({v:,}, {v/total*100:.2f}%)" for l, v in zip(labels, vals)]
        ncol = 2 if n > 16 else 1
        ax.legend(leg, loc="center left", bbox_to_anchor=(1.18, 0.5),
                  fontsize=7.5 if n > 16 else 9, frameon=False, ncol=ncol)
        ax.set_position([0.02, 0.05, 0.55, 0.85])
    else:
        fig, ax = plt.subplots(figsize=(8, 8))
        ax.pie(vals, colors=colors, startangle=90, counterclock=False,
               labels=[f"{l}\n{v:,} ({v/total*100:.1f}%)" for l, v in zip(labels, vals)],
               labeldistance=1.08, textprops=dict(fontsize=9, color="#333"),
               wedgeprops=dict(edgecolor="white", linewidth=3))
    ax.set_title(f"{name}  —  {n} classes, {total:,} rows", fontsize=13, pad=18, color="#222")
    plt.savefig(fname, dpi=140, bbox_inches="tight"); plt.close()
    print(f"saved {fname}")


# ───────────────────────── test.py plots ─────────────────────────
def plot_feature_importance(results, top_n, fname):
    n_models = len(results)
    fig, axes = plt.subplots(n_models, 1, figsize=(12, 4 * n_models))
    if n_models == 1:
        axes = [axes]
    for idx, (model_name, imp) in enumerate(results.items()):
        sorted_features = sorted(imp.items(), key=lambda x: x[1], reverse=True)[:top_n]
        features, scores = zip(*sorted_features)
        scores = np.array(scores)
        if scores.max() > 0:
            scores = scores / scores.max()
        ax = axes[idx]
        y_pos = np.arange(len(features))
        ax.barh(y_pos, scores)
        ax.set_yticks(y_pos); ax.set_yticklabels(features, fontsize=8)
        ax.invert_yaxis()
        ax.set_xlabel('Normalized Importance Score')
        ax.set_title(f'{model_name} - Top {top_n} Important Features')
        ax.grid(axis='x', alpha=0.3)
    plt.tight_layout(); plt.savefig(fname, dpi=150, bbox_inches='tight'); plt.close()
    print(f"saved {fname}")


def plot_confusion_matrices(results, fname, binary_labels=('Normal', 'Attack')):
    """results: {name: {'confusion_matrix': cm, 'num_classes': n}} — same rules as test.py."""
    n_models = len(results)
    num_classes = list(results.values())[0]['num_classes']
    if num_classes == 2:
        fig, axes = plt.subplots(1, n_models, figsize=(5 * n_models, 4))
        axes = [axes] if n_models == 1 else axes
        for idx, (model_name, r) in enumerate(results.items()):
            sns.heatmap(np.asarray(r['confusion_matrix']), annot=True, fmt='d', cmap='Blues',
                        ax=axes[idx], xticklabels=list(binary_labels), yticklabels=list(binary_labels))
            axes[idx].set_xlabel('Predicted'); axes[idx].set_ylabel('Actual')
            axes[idx].set_title(f'{model_name}')
    else:
        fig, axes = plt.subplots(1, n_models, figsize=(6 * n_models, 5))
        axes = [axes] if n_models == 1 else axes
        for idx, (model_name, r) in enumerate(results.items()):
            cm = np.asarray(r['confusion_matrix'])
            nc = r['num_classes']
            cmn = np.nan_to_num(cm.astype('float') / cm.sum(axis=1)[:, np.newaxis])
            ax = axes[idx]
            sns.heatmap(cmn, annot=False, cmap='Blues', ax=ax, vmin=0, vmax=1,
                        cbar_kws={'label': 'Accuracy'})
            ax.set_xlabel(f'Predicted Class (1-{nc})'); ax.set_ylabel(f'Actual Class (1-{nc})')
            ax.set_title(f'{model_name}\n({nc} {r.get("what", "classes")})')
            ax.plot([0, nc], [0, nc], 'r--', linewidth=1, alpha=0.5)
    plt.tight_layout(); plt.savefig(fname, dpi=150, bbox_inches='tight'); plt.close()
    print(f"saved {fname}")


def plot_detailed_confusion_matrix(cm, label_names, model_name, fname):
    cm = np.asarray(cm)
    n = len(cm)
    fig, ax = plt.subplots(figsize=(20, 16) if n > 20 else (max(8, n * 0.9 + 3), max(6, n * 0.8 + 2)))
    im = ax.imshow(cm, cmap='Blues', aspect='auto')
    cbar = plt.colorbar(im, ax=ax); cbar.set_label('Count', rotation=270, labelpad=20)
    ax.set_xticks(np.arange(n)); ax.set_yticks(np.arange(n))
    ax.set_xticklabels(label_names, rotation=90, ha='right', fontsize=8)
    ax.set_yticklabels(label_names, fontsize=8)
    for i in range(n):
        for j in range(n):
            v = cm[i, j]
            if v > 0:
                ax.text(j, i, f'{v}', ha='center', va='center',
                        color='white' if v > cm.max() / 2 else 'black',
                        fontsize=6 if n > 20 else 9)
    ax.set_xlabel('Predicted Label', fontsize=12); ax.set_ylabel('Actual Label', fontsize=12)
    ax.set_title(f'Confusion Matrix - {model_name} (Detailed)', fontsize=14)
    plt.tight_layout(); plt.savefig(fname, dpi=300, bbox_inches='tight'); plt.close()
    print(f"saved {fname}")


def plot_metrics_comparison(results, fname, title='Performance Comparison Across All Models'):
    metrics = ['accuracy', 'precision', 'recall', 'f1_score', 'detection_rate']
    metric_labels = ['Accuracy', 'Precision', 'Recall', 'F1-Score', 'Detection Rate']
    # drop Detection Rate if no model has it
    if all(np.isnan(r.get('detection_rate', np.nan)) for r in results.values()):
        metrics, metric_labels = metrics[:4], metric_labels[:4]
    names = list(results.keys())
    x = np.arange(len(metrics))
    width = min(0.15, 0.8 / len(names))
    fig, ax = plt.subplots(figsize=(14, 6))
    for idx, name in enumerate(names):
        vals = [results[name].get(m, np.nan) for m in metrics]
        offset = width * (idx - len(names) / 2) + width / 2
        ax.bar(x + offset, vals, width, label=name)
    ax.set_xlabel('Metrics'); ax.set_ylabel('Score'); ax.set_title(title)
    ax.set_xticks(x); ax.set_xticklabels(metric_labels)
    ax.legend(fontsize=9, loc='center left', bbox_to_anchor=(1.01, 0.5), frameon=False)
    ax.grid(axis='y', alpha=0.3)
    ax.set_ylim([0, 1.1])
    plt.tight_layout(); plt.savefig(fname, dpi=150, bbox_inches='tight'); plt.close()
    print(f"saved {fname}")


# ───────────────────────── data collection ─────────────────────────
def detection_rate(cm, classes):
    """fraction of attack rows that were NOT predicted as any benign class"""
    cm = np.asarray(cm); classes = list(classes)
    ben = [i for i, c in enumerate(classes) if c in BENIGN_CLASSES or c == 'Benign']
    atk = [i for i in range(len(classes)) if i not in ben]
    if classes == ['Attack', 'Benign']:
        ben, atk = [1], [0]
    tot = cm[atk].sum()
    return float(cm[np.ix_(atk, atk)].sum() / tot) if tot else np.nan


def read_benchmark(R):
    out = {}
    for tag, folder in [('', 'benchmark'), (' +port', 'benchmark_with_port')]:
        for mode in ('finegrained', 'coarse', 'binary'):
            d = os.path.join(R, folder, mode)
            mj, cc = os.path.join(d, 'metrics.json'), os.path.join(d, 'XGBoost_confusion.csv')
            if not (os.path.exists(mj) and os.path.exists(cc)):
                continue
            meta = json.load(open(mj, encoding='utf-8'))
            r = [x for x in meta['results'] if x['model'] == 'XGBoost'][0]
            cm = pd.read_csv(cc, index_col=0)
            out[f'XGBoost {mode}{tag}'] = dict(
                accuracy=r['accuracy'], precision=r['macro_precision'], recall=r['macro_recall'],
                f1_score=r['macro_f1'], detection_rate=detection_rate(cm.values, list(cm.columns)),
                confusion_matrix=cm.values, classes=list(cm.columns), num_classes=len(cm.columns),
                top_features=r.get('top_features') or {}, mode=mode, port=bool(tag))
    return out


def read_train_counts(R):
    log = os.path.join(R, 'logs', '01_benchmark.log')
    if not os.path.exists(log):
        return None
    txt = open(log, encoding='utf-8', errors='replace').read()
    m = re.search(r'Train class counts:\s*\n(.*?)\n\s*\n', txt, re.S)
    if not m:
        return None
    counts = {}
    for line in m.group(1).splitlines()[1:]:
        p = line.split()
        if len(p) == 2 and p[1].isdigit():
            counts[p[0]] = int(p[1])
    return counts or None


def read_fewshot(R):
    out = {}
    specs = [('ProtoNet 54-cls', 'protonet', '54class'), ('ProtoNet 54-cls hard', 'protonet', '54class_hard'),
             ('MAML 54-cls', 'maml', '54class')]
    for name, folder, mode in specs:
        for f in sorted(glob.glob(os.path.join(R, folder, f'eval_{mode}_[0-9]*shot.json'))):
            e = json.load(open(f)); k = e['k_shot']
            out[f'{name} {k}-shot'] = dict(
                accuracy=e['accuracy'], precision=e['precision'], recall=e['recall'],
                f1_score=e['f1_score'], detection_rate=np.nan,
                confusion_matrix=e['confusion_matrix'], classes=e['classes'],
                num_classes=len(e['classes']), what='novel classes', k=k)
    ids = {}
    for f in sorted(glob.glob(os.path.join(R, 'IDS_protonet', 'eval_ids_*shot.json'))):
        e = json.load(open(f)); k = e['k_shot']
        ids[f'IDS-ProtoNet {k}-shot'] = dict(
            accuracy=e['accuracy'], precision=e['precision'], recall=e['recall'],
            f1_score=e['f1_score'], detection_rate=e['detection_rate'],
            false_alarm_rate=e['false_alarm_rate'],
            confusion_matrix=e['confusion_matrix'], classes=['Normal', 'Attack'], num_classes=2, k=k)
    return out, ids


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--results', default=DEFAULT_RESULTS)
    R = ap.parse_args().results
    out = os.path.join(R, 'thesis_plots'); os.makedirs(out, exist_ok=True)

    bench = read_benchmark(R)
    # ── pies (testplot.py) ──
    fine = os.path.join(R, 'benchmark', 'finegrained', 'XGBoost_per_class.csv')
    if os.path.exists(fine):
        s = pd.read_csv(fine)
        pie('IoT IDS dataset — test.csv (real rows)', dict(zip(s['class'], s['support'])),
            os.path.join(out, 'pie_test_finegrained.png'))
    coarse = os.path.join(R, 'benchmark', 'coarse', 'XGBoost_per_class.csv')
    if os.path.exists(coarse):
        s = pd.read_csv(coarse)
        pie('IoT IDS dataset — test.csv, 10 categories', dict(zip(s['class'], s['support'])),
            os.path.join(out, 'pie_test_coarse.png'))
    tc = read_train_counts(R)
    if tc:
        pie('IoT IDS dataset — train.csv (after balancing)', tc, os.path.join(out, 'pie_train_finegrained.png'))

    # ── benchmark (test.py) ──
    if bench:
        plot_metrics_comparison({k: v for k, v in bench.items()},
                                os.path.join(out, 'metrics_comparison_xgboost.png'),
                                'XGBoost — Performance Comparison (test.csv)')
        for mode in ('finegrained', 'coarse', 'binary'):
            sub = {k: v for k, v in bench.items() if v['mode'] == mode}
            if sub:
                if mode == 'binary':   # columns are ['Attack','Benign'] → reorder to Normal/Attack
                    for v in sub.values():
                        cm = np.asarray(v['confusion_matrix'])
                        if v['classes'] == ['Attack', 'Benign']:
                            v['confusion_matrix'] = cm[[1, 0]][:, [1, 0]]
                plot_confusion_matrices(sub, os.path.join(out, f'confusion_matrices_xgboost_{mode}.png'))
        for k, v in bench.items():
            if v['mode'] != 'binary':
                plot_detailed_confusion_matrix(v['confusion_matrix'], v['classes'], k,
                    os.path.join(out, f'confusion_matrix_detailed_{k.replace(" ", "_").replace("+", "")}.png'))
        fi = {k: v['top_features'] for k, v in bench.items() if v['top_features']}
        if fi:
            plot_feature_importance(fi, 20, os.path.join(out, 'feature_importance.png'))

    # ── few-shot (test.py) ──
    fs, ids = read_fewshot(R)
    if fs or ids:
        plot_metrics_comparison({**fs, **ids}, os.path.join(out, 'metrics_comparison_fewshot.png'),
                                'Few-shot — Performance Comparison (novel classes, test.csv)')
        for k in (1, 5):
            sub = {n: v for n, v in fs.items() if v['k'] == k}
            if sub:
                plot_confusion_matrices(sub, os.path.join(out, f'confusion_matrices_fewshot_{k}shot.png'))
            for n, v in sub.items():
                plot_detailed_confusion_matrix(v['confusion_matrix'], v['classes'], n,
                    os.path.join(out, f'confusion_matrix_detailed_{n.replace(" ", "_")}.png'))
        if ids:
            plot_confusion_matrices(ids, os.path.join(out, 'confusion_matrices_ids_protonet.png'))
    else:
        print('No few-shot eval_*.json found — run fewshot_eval.py first for the few-shot figures.')
    print(f'[DONE] → {out}')


if __name__ == '__main__':
    main()
