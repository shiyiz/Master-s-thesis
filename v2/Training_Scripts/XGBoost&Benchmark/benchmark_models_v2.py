"""
benchmark_models_v2.py — XGBoost / tree benchmark on the leakage-free prepared data
==================================================================================
Changes vs. benchmark_models.py:
  * Reads prepared/train.csv for training and prepared/test.csv for evaluation.
  * REMOVED: internal train_test_split, StandardScaler (already done, train-only,
    when the split was prepared). No SMOTE in this script.
  * Label modes: finegrained (54), coarse (10), binary (Benign vs Attack).
  * dst_port: dropped by default (same as the original benchmark's DROP_COLS);
    use --keep_port to keep it (for the port-memorisation comparison).
  * Saves per-class precision/recall/F1 (CSV), confusion matrix (CSV + PNG),
    metrics.json, feature importance, and the trained model.

Usage:
  python benchmark_models_v2.py                                  # finegrained (54) + coarse (10), XGBoost
  python benchmark_models_v2.py --replot --out "...\\benchmark_with_port"   # redraw figures only
  python benchmark_models_v2.py --mode finegrained --models XGBoost RandomForest
  python benchmark_models_v2.py --keep_port --out "...\\results_v2\\benchmark_with_port"
  python benchmark_models_v2.py --gpu                            # XGBoost on CUDA
  python benchmark_models_v2.py --max_rows 50000                 # quick dry run
"""
import os, sys, json, time, argparse, warnings
warnings.filterwarnings('ignore')
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
from matplotlib.colors import LinearSegmentedColormap
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import (accuracy_score, f1_score, precision_score, recall_score,
                             classification_report, confusion_matrix,
                             precision_recall_fscore_support)
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from prepared_loader import load_prepared, DEFAULT_PREPARED, DEFAULT_RESULTS

RANDOM_STATE = 42
TOP_FEATS = 20
MODE_TO_LOADER = {'finegrained': 'fine', 'coarse': 'coarse', 'binary': 'binary'}

BG, FG, GRIDC, SPINE, AXBG = '#FFFFFF', '#0D1B2A', '#BBDEFB', '#90CAF9', '#E3F2FD'
plt.rcParams.update({
    'figure.facecolor': BG, 'axes.facecolor': AXBG, 'axes.edgecolor': SPINE,
    'axes.labelcolor': FG, 'axes.titlecolor': FG, 'xtick.color': FG, 'ytick.color': FG,
    'text.color': FG, 'grid.color': GRIDC, 'grid.linewidth': 0.7,
    'font.family': 'DejaVu Sans', 'font.size': 10, 'axes.titlesize': 13,
    'axes.titleweight': 'bold', 'figure.dpi': 120,
})


def get_models(names, n_classes, gpu, n_estimators):
    xgb_kw = dict(n_estimators=n_estimators, max_depth=7, learning_rate=0.05,
                  subsample=0.85, colsample_bytree=0.85, min_child_weight=3,
                  gamma=0.1, reg_alpha=0.1, reg_lambda=1.5,
                  random_state=RANDOM_STATE, n_jobs=-1, tree_method='hist')
    if gpu:
        xgb_kw['device'] = 'cuda'
    if n_classes == 2:
        xgb_kw.update(objective='binary:logistic', eval_metric='logloss')
    else:
        xgb_kw.update(objective='multi:softprob', eval_metric='mlogloss')
    reg = {
        'XGBoost': lambda: XGBClassifier(**xgb_kw),
        'RandomForest': lambda: RandomForestClassifier(
            n_estimators=200, n_jobs=-1, random_state=RANDOM_STATE),
        'DecisionTree': lambda: DecisionTreeClassifier(random_state=RANDOM_STATE),
    }
    return {n: reg[n]() for n in names}


TAG = {'finegrained': '54-Class', 'coarse': '10-Class', 'binary': '2-Class'}


def plot_confusion(cm, classes, name, mode, acc, f1, path):
    """Same figure as plot_confusion() in the original benchmark_models.py (paper Fig. 6)."""
    cm = np.asarray(cm)
    cm_norm = cm.astype(float) / np.maximum(cm.sum(axis=1, keepdims=True), 1)
    n = len(classes)
    cmap = LinearSegmentedColormap.from_list(
        'blue_heat', ['#FFFFFF', '#BBDEFB', '#1E88E5', '#1565C0', '#0D47A1'])
    fig, ax = plt.subplots(figsize=(max(10, n * 0.75), max(8, n * 0.65)))
    fig.patch.set_facecolor(BG)
    sns.heatmap(cm_norm, annot=True, fmt='.2f', cmap=cmap,
                xticklabels=classes, yticklabels=classes,
                ax=ax, linewidths=0.5, linecolor='#DDDDDD',
                cbar_kws={'shrink': 0.8},
                annot_kws={'size': 7 if n > 15 else 9, 'color': FG})
    ax.set_xlabel('Predicted', labelpad=12, fontsize=11, color=FG)
    ax.set_ylabel('True', labelpad=12, fontsize=11, color=FG)
    ax.set_title(f'Confusion Matrix — {name} ({TAG[mode]})\n'
                 f'Acc={acc:.4f}  F1={f1:.4f}', pad=14, fontsize=13, color=FG)
    ax.tick_params(axis='x', rotation=45, labelsize=7 if n > 15 else 9, colors=FG)
    ax.tick_params(axis='y', rotation=0, labelsize=7 if n > 15 else 9, colors=FG)
    plt.tight_layout(); plt.savefig(path, dpi=150, bbox_inches='tight', facecolor=BG); plt.close()


def top_importances(model, feats):
    if not hasattr(model, 'feature_importances_'):
        return None
    imps = np.asarray(model.feature_importances_, dtype=float)
    imps = imps / (imps.max() + 1e-10)
    idx = np.argsort(imps)[::-1][:TOP_FEATS]
    return {feats[i]: float(imps[i]) for i in idx}


def plot_importance(top, name, mode, path):
    """Same figure as plot_feature_importance() in the original benchmark_models.py (paper Fig. 7)."""
    if not top:
        return
    feats, imps = list(top.keys()), np.array(list(top.values()))
    n = len(feats)
    fig, ax = plt.subplots(figsize=(11, max(5, n * 0.40)))
    fig.patch.set_facecolor(BG); ax.set_facecolor(AXBG)
    colors = plt.cm.Blues(np.linspace(0.3, 0.95, n))
    bars = ax.barh(range(n), imps[::-1], color=colors, edgecolor='white', linewidth=0.5, height=0.68)
    ax.set_yticks(range(n)); ax.set_yticklabels(feats[::-1], fontsize=9, color=FG)
    ax.set_xlabel('Normalised Importance', labelpad=10, color=FG)
    ax.set_title(f'Top {n} Feature Importances — {name} ({TAG[mode]})', pad=12, fontsize=13, color=FG)
    ax.xaxis.grid(True, alpha=0.5, linestyle='--', color=GRIDC); ax.set_axisbelow(True)
    ax.spines[['top', 'right']].set_visible(False); ax.spines[['left', 'bottom']].set_color(SPINE)
    for bar, v in zip(bars, imps[::-1]):
        ax.text(v + 0.008, bar.get_y() + bar.get_height() / 2, f'{v:.3f}', va='center', fontsize=8, color=FG)
    plt.tight_layout(); plt.savefig(path, dpi=150, bbox_inches='tight', facecolor=BG); plt.close()


def replot(out_root):
    """Redraw Fig. 6/7-style plots from saved results (no retraining)."""
    for mode in TAG:
        d = os.path.join(out_root, mode)
        mj, cc = os.path.join(d, 'metrics.json'), os.path.join(d, 'XGBoost_confusion.csv')
        if not (os.path.exists(mj) and os.path.exists(cc)):
            continue
        r = [x for x in json.load(open(mj, encoding='utf-8'))['results'] if x['model'] == 'XGBoost'][0]
        cm = pd.read_csv(cc, index_col=0)
        plot_confusion(cm.values, list(cm.columns), 'XGBoost', mode, r['accuracy'], r['macro_f1'],
                       os.path.join(d, 'XGBoost_confusion.png'))
        plot_importance(r.get('top_features'), 'XGBoost', mode,
                        os.path.join(d, 'XGBoost_feature_importance.png'))
        print('  replotted', d)


def run(args, mode):
    out = os.path.join(args.out, mode)
    os.makedirs(out, exist_ok=True)
    print(f'\n{"=" * 68}\n  BENCHMARK — {mode.upper()}\n{"=" * 68}')
    d = load_prepared(args.prepared, label_mode=MODE_TO_LOADER[mode],
                      drop_port=not args.keep_port, max_rows=args.max_rows)
    le = LabelEncoder().fit(np.concatenate([d['y_train'], d['y_test']]))
    y_tr, y_te = le.transform(d['y_train']), le.transform(d['y_test'])
    classes = list(le.classes_)
    print('\n  Train class counts:\n' +
          pd.Series(d['y_train']).value_counts().to_string())
    print('\n  Test class counts (real rows):\n' +
          pd.Series(d['y_test']).value_counts().to_string())

    summary = []
    for name, model in get_models(args.models, len(classes), args.gpu,
                                  args.n_estimators).items():
        print(f'\n  [{name}] training on {len(y_tr):,} rows ...', flush=True)
        t0 = time.time(); model.fit(d['X_train'], y_tr); t_train = time.time() - t0
        t0 = time.time(); y_pred = np.asarray(model.predict(d['X_test'])).astype(int); t_pred = time.time() - t0
        m = dict(model=name, mode=mode, n_classes=len(classes),
                 train_rows=int(len(y_tr)), test_rows=int(len(y_te)),
                 keep_port=bool(args.keep_port),
                 accuracy=accuracy_score(y_te, y_pred),
                 macro_f1=f1_score(y_te, y_pred, average='macro', zero_division=0),
                 macro_precision=precision_score(y_te, y_pred, average='macro', zero_division=0),
                 macro_recall=recall_score(y_te, y_pred, average='macro', zero_division=0),
                 weighted_f1=f1_score(y_te, y_pred, average='weighted', zero_division=0),
                 train_seconds=t_train, predict_seconds=t_pred)
        print(f'  [{name}] {t_train:.1f}s | Acc={m["accuracy"]:.4f} '
              f'macroF1={m["macro_f1"]:.4f} macroP={m["macro_precision"]:.4f} '
              f'macroR={m["macro_recall"]:.4f}')

        p, r, f1, s = precision_recall_fscore_support(
            y_te, y_pred, labels=range(len(classes)), zero_division=0)
        pd.DataFrame({'class': classes, 'precision': p, 'recall': r, 'f1': f1,
                      'support': s}).to_csv(os.path.join(out, f'{name}_per_class.csv'), index=False)
        with open(os.path.join(out, f'{name}_report.txt'), 'w', encoding='utf-8') as fh:
            fh.write(classification_report(y_te, y_pred, labels=range(len(classes)),
                                           target_names=classes, digits=4, zero_division=0))
        cm = confusion_matrix(y_te, y_pred, labels=range(len(classes)))
        pd.DataFrame(cm, index=classes, columns=classes).to_csv(
            os.path.join(out, f'{name}_confusion.csv'))
        plot_confusion(cm, classes, name, mode, m['accuracy'], m['macro_f1'],
                       os.path.join(out, f'{name}_confusion.png'))
        m['top_features'] = top_importances(model, d['features'])
        plot_importance(m['top_features'], name, mode,
                        os.path.join(out, f'{name}_feature_importance.png'))
        if name == 'XGBoost':
            model.save_model(os.path.join(out, 'xgboost_model.json'))
        summary.append(m)

    with open(os.path.join(out, 'metrics.json'), 'w', encoding='utf-8') as fh:
        json.dump(dict(features=d['features'], classes=classes, results=summary),
                  fh, indent=2)
    print(f'\n  Saved results → {out}')
    return summary


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--prepared', default=DEFAULT_PREPARED)
    ap.add_argument('--out', default=os.path.join(DEFAULT_RESULTS, 'benchmark'))
    ap.add_argument('--mode', choices=['finegrained', 'coarse', 'binary', 'all'], default='all',
                    help="all = finegrained + coarse (the paper's two settings); binary only on request")
    ap.add_argument('--replot', action='store_true',
                    help='only redraw the figures from results already in --out (no training)')
    ap.add_argument('--models', nargs='+', default=['XGBoost'],
                    choices=['XGBoost', 'RandomForest', 'DecisionTree'])
    ap.add_argument('--keep_port', action='store_true',
                    help='keep dst_port as a feature (default: dropped, as in the original benchmark)')
    ap.add_argument('--n_estimators', type=int, default=500)
    ap.add_argument('--gpu', action='store_true')
    ap.add_argument('--max_rows', type=int, default=None, help='dry-run subsample per split')
    args = ap.parse_args()

    if args.replot:
        replot(args.out); sys.exit(0)
    modes = ['finegrained', 'coarse'] if args.mode == 'all' else [args.mode]
    allres = []
    for md in modes:
        allres += run(args, md)
    os.makedirs(args.out, exist_ok=True)
    pd.DataFrame([{k: v for k, v in r.items() if k != 'top_features'} for r in allres]) \
      .to_csv(os.path.join(args.out, 'summary.csv'), index=False)
    print(f'\n[DONE] Results in: {os.path.abspath(args.out)}')
