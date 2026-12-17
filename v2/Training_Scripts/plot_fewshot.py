"""
plot_fewshot.py — plots for the few-shot results (ProtoNet, IDS-ProtoNet, MAML)
===============================================================================
Reads what the v2 few-shot scripts already saved (history .npy + final_results
.json) — no retraining needed — and writes PNGs next to them:

  <model>/..._learning_curves.png   train loss/acc + base & validation accuracy
  <model>/..._test_kshot.png        final meta-test accuracy per k-shot (95% CI)
  IDS_protonet/IDS_learning_curves.png   + ADR / FAR during training
  IDS_protonet/IDS_per_class_ADR.png     per novel attack, 1-shot vs 5-shot
  fewshot_summary.png               all few-shot models side by side

Usage:
  python plot_fewshot.py                       # default results_v2 folder
  python plot_fewshot.py --results "D:\\...\\results_v2"
"""
import os, sys, json, argparse
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from prepared_loader import DEFAULT_RESULTS
except Exception:
    DEFAULT_RESULTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results", "IDS")

C = {'loss': '#E84855', 'train': '#90CAF9', 'base': '#1565C0', 'val': '#F4A259',
     'adr': '#2A9D8F', 'far': '#E84855', 'k1': '#90CAF9', 'k5': '#1565C0', 'k10': '#0D47A1'}
plt.rcParams.update({'font.size': 10, 'axes.titleweight': 'bold', 'figure.dpi': 120,
                     'axes.spines.top': False, 'axes.spines.right': False})


def rolling(x, w=100):
    x = np.asarray(x, float)
    if len(x) < w:
        return x
    return np.convolve(x, np.ones(w) / w, mode='valid')


def load(folder, hist_name, res_name):
    h = os.path.join(folder, hist_name); r = os.path.join(folder, res_name)
    if not (os.path.exists(h) and os.path.exists(r)):
        return None, None
    hist = np.load(h, allow_pickle=True).item()
    with open(r, encoding='utf-8') as fh:
        res = json.load(fh)
    return hist, res


def eval_x(hist, key, episodes):
    n = len(hist.get(key, []))
    step = episodes // max(n, 1)
    return np.arange(1, n + 1) * step


def plot_curves(hist, res, title, path, ids=False):
    ep = len(hist['train_loss'])
    ncol = 3 if ids else 2
    fig, ax = plt.subplots(1, ncol, figsize=(6 * ncol, 4.3))
    ax[0].plot(np.arange(len(rolling(hist['train_loss']))) + 100, rolling(hist['train_loss']), c=C['loss'])
    ax[0].set_title('Training loss (rolling mean, 100 ep)'); ax[0].set_xlabel('Episode')

    ax[1].plot(np.arange(len(rolling(hist['train_acc']))) + 100, rolling(hist['train_acc']),
               c=C['train'], label='train episodes (rolling)')
    xb = eval_x(hist, 'base_acc', ep)
    ax[1].plot(xb, hist['base_acc'], 'o-', c=C['base'], ms=3, label='base classes (train.csv)')
    vkey = 'ids_acc' if ids else 'val_novel_acc'
    vlab = 'IDS 4-way val (train.csv)' if ids else 'novel classes val (train.csv)'
    ax[1].plot(eval_x(hist, vkey, ep), hist[vkey], 's-', c=C['val'], ms=3, label=vlab)
    ax[1].set_ylim(0, 1.02); ax[1].set_xlabel('Episode'); ax[1].set_title('Accuracy')
    ax[1].legend(loc='lower right', fontsize=8); ax[1].grid(alpha=.3)

    if ids:
        xa = eval_x(hist, 'adr', ep)
        ax[2].plot(xa, hist['adr'], 'o-', c=C['adr'], ms=3, label='ADR (detection rate)')
        ax[2].plot(xa, hist['far'], 's-', c=C['far'], ms=3, label='FAR (false alarms)')
        ax[2].set_ylim(0, 1.02); ax[2].set_xlabel('Episode'); ax[2].grid(alpha=.3)
        ax[2].set_title('ADR / FAR on validation'); ax[2].legend(fontsize=8)
    fig.suptitle(title, fontweight='bold')
    plt.tight_layout(); plt.savefig(path, dpi=150, bbox_inches='tight'); plt.close()
    print('  saved', path)


def plot_kshot(res, title, path, ids=False):
    tr = res['test_results']
    keys = list(tr.keys())
    acc = [tr[k]['episode_acc' if ids else 'acc'] for k in keys]
    ci = [tr[k]['episode_acc_ci95' if ids else 'ci95'] for k in keys]
    labels = [k.replace('way_', '-way ').replace('shot', '-shot') for k in keys]
    fig, ax = plt.subplots(figsize=(max(5, 2.2 * len(keys) + (2 if ids else 0)), 4.3))
    if ids:
        x = np.arange(len(keys)); w = 0.26
        for j, (name, kk, kci, col) in enumerate([('Episode acc', 'episode_acc', 'episode_acc_ci95', C['base']),
                                                  ('ADR', 'ADR', 'ADR_ci95', C['adr']),
                                                  ('FAR', 'FAR', 'FAR_ci95', C['far'])]):
            v = [tr[k][kk] for k in keys]; e = [tr[k][kci] for k in keys]
            b = ax.bar(x + (j - 1) * w, v, w, yerr=e, capsize=3, color=col, label=name)
            for bi, vi in zip(b, v):
                ax.text(bi.get_x() + bi.get_width() / 2, vi + 0.02, f'{vi:.3f}', ha='center', fontsize=8)
        ax.set_xticks(x); ax.set_xticklabels(labels); ax.legend(fontsize=8, loc='center right')
    else:
        b = ax.bar(labels, acc, yerr=ci, capsize=4,
                   color=[C['k1'], C['k5'], C['k10']][:len(keys)], width=0.5)
        for bi, vi in zip(b, acc):
            ax.text(bi.get_x() + bi.get_width() / 2, vi + 0.02, f'{vi:.3f}', ha='center', fontsize=9)
    ax.set_ylim(0, 1.1); ax.set_ylabel('Score'); ax.set_title(title); ax.grid(axis='y', alpha=.3)
    plt.tight_layout(); plt.savefig(path, dpi=150, bbox_inches='tight'); plt.close()
    print('  saved', path)


def plot_ids_per_class(res, path):
    tr = res['test_results']
    keys = list(tr.keys())
    classes = sorted({c for k in keys for c in tr[k]['per_class_ADR']})
    y = np.arange(len(classes)); h = 0.8 / len(keys)
    cols = [C['k1'], C['k5'], C['k10']]
    fig, ax = plt.subplots(figsize=(9, 0.5 * len(classes) + 1.5))
    for j, k in enumerate(keys):
        v = [tr[k]['per_class_ADR'].get(c, np.nan) for c in classes]
        ax.barh(y + (j - (len(keys) - 1) / 2) * h, v, h, color=cols[j % 3],
                label=k.replace('way_', '-way ').replace('shot', '-shot'))
    ax.set_yticks(y); ax.set_yticklabels(classes); ax.set_xlim(0, 1.05)
    ax.set_xlabel('Attack detection rate (test.csv)'); ax.grid(axis='x', alpha=.3)
    ax.set_title('IDS-ProtoNet — per novel attack ADR'); ax.legend(fontsize=8, loc='lower right')
    plt.tight_layout(); plt.savefig(path, dpi=150, bbox_inches='tight'); plt.close()
    print('  saved', path)


def plot_summary(rows, path):
    if not rows:
        return
    names = [r[0] for r in rows]; ks = sorted({k for r in rows for k in r[1]})
    x = np.arange(len(names)); w = 0.8 / len(ks); cols = {1: C['k1'], 5: C['k5'], 10: C['k10']}
    fig, ax = plt.subplots(figsize=(2.2 * len(names) + 2, 4.5))
    for j, k in enumerate(ks):
        v = [r[1].get(k, (np.nan, 0))[0] for r in rows]; e = [r[1].get(k, (0, 0))[1] for r in rows]
        b = ax.bar(x + (j - (len(ks) - 1) / 2) * w, v, w, yerr=e, capsize=3, color=cols.get(k), label=f'{k}-shot')
        for bi, vi in zip(b, v):
            if not np.isnan(vi):
                ax.text(bi.get_x() + bi.get_width() / 2, vi + 0.02, f'{vi:.3f}', ha='center', fontsize=8)
    ax.set_xticks(x); ax.set_xticklabels(names); ax.set_ylim(0, 1.1)
    ax.set_ylabel('Meta-test accuracy (novel classes, test.csv)')
    ax.set_title('Few-shot comparison'); ax.legend(fontsize=8); ax.grid(axis='y', alpha=.3)
    plt.tight_layout(); plt.savefig(path, dpi=150, bbox_inches='tight'); plt.close()
    print('  saved', path)


def plot_fig8(R, path):
    """Paper Fig. 8 (same look as the original figure): meta-training of MAML and ProtoNet,
    5-way 5-shot, 54-class. (a) novel-class accuracy at each evaluation (validation rows
    from train.csv, 200 episodes), (b) training loss smoothed over 100 episodes."""
    from matplotlib.ticker import PercentFormatter
    runs = []
    for name, folder, prefix, col in [('MAML', 'maml', 'maml_iot', '#1f77b4'),
                                      ('ProtoNet', 'protonet', 'protonet_iot', '#E8505B')]:
        h = os.path.join(R, folder, f'{prefix}_history_54class.npy')
        if os.path.exists(h):
            runs.append((name, np.load(h, allow_pickle=True).item(), col))
    if len(runs) < 2:
        return
    BGAX = '#F4F8FD'
    fig, ax = plt.subplots(1, 2, figsize=(14, 4.8))
    for a in ax:
        a.set_facecolor(BGAX); a.grid(alpha=.5, color='#DDE7F3'); a.set_axisbelow(True)
    for name, h, col in runs:
        ep = len(h['train_loss'])
        x = eval_x(h, 'val_novel_acc', ep); y = np.asarray(h['val_novel_acc'])
        ax[0].plot(x, y, '-', c=col, lw=1.4, label=name)
        b = int(np.argmax(y))
        ax[0].plot([x[b]], [y[b]], marker='*', ms=13, c=col, ls='none',
                   label=f'{name} best={y[b]:.4f}')
        rl = rolling(h['train_loss'], 100)
        ax[1].plot(np.arange(len(rl)) + 100, rl, c=col, lw=1.2, label=f'{name} (smoothed)')
    ax[0].yaxis.set_major_formatter(PercentFormatter(1.0, decimals=0))
    ax[0].set_xlabel('Episode'); ax[0].set_ylabel('Novel Class Accuracy')
    ax[0].set_title('Novel Class Accuracy During Meta-Training\n(5-way 5-shot, 200 eval episodes)',
                    fontweight='bold', fontsize=11)
    ax[0].legend(fontsize=8, loc='best')
    ax[1].set_xlabel('Episode'); ax[1].set_ylabel('Cross-Entropy Loss')
    ax[1].set_title('Training Loss Convergence\n(smoothed over 100 episodes)', fontweight='bold', fontsize=11)
    ax[1].set_ylim(bottom=0); ax[1].legend(fontsize=8)
    plt.tight_layout(); plt.savefig(path, dpi=200, bbox_inches='tight'); plt.close()
    print('  saved', path)


def kshot_dict(res, ids=False):
    out = {}
    for k, v in res['test_results'].items():
        kk = int(k.split('_')[1].replace('shot', ''))
        out[kk] = (v['episode_acc'], v['episode_acc_ci95']) if ids else (v['acc'], v['ci95'])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--results', default=DEFAULT_RESULTS)
    R = ap.parse_args().results
    rows = []
    for model, folder, prefix in [('ProtoNet', 'protonet', 'protonet_iot'), ('MAML', 'maml', 'maml_iot')]:
        for mode in ('54class', '54class_hard'):
            d = os.path.join(R, folder)
            hist, res = load(d, f'{prefix}_history_{mode}.npy', f'final_results_{mode}.json')
            if hist is None:
                continue
            nw = res['n_way_test']
            plot_curves(hist, res, f'{model} {mode} — {nw}-way {res["k_shot"]}-shot training',
                        os.path.join(d, f'{prefix}_learning_curves_{mode}.png'))
            plot_kshot(res, f'{model} {mode} — meta-test on novel classes (test.csv)',
                       os.path.join(d, f'{prefix}_test_kshot_{mode}.png'))
            rows.append((f'{model}\n{mode} ({nw}-way)', kshot_dict(res)))
    d = os.path.join(R, 'IDS_protonet')
    hist, res = load(d, 'IDS_protonet_history.npy', 'IDS_final_results.json')
    if hist is not None:
        plot_curves(hist, res, 'IDS-ProtoNet — training (5-way base episodes)',
                    os.path.join(d, 'IDS_learning_curves.png'), ids=True)
        plot_kshot(res, 'IDS-ProtoNet — 3 benign + 1 novel attack (test.csv)',
                   os.path.join(d, 'IDS_test_kshot.png'), ids=True)
        plot_ids_per_class(res, os.path.join(d, 'IDS_per_class_ADR.png'))
        rows.append(('IDS-ProtoNet\n(4-way)', kshot_dict(res, ids=True)))
    plot_summary(rows, os.path.join(R, 'fewshot_summary.png'))
    plot_fig8(R, os.path.join(R, 'fig8_maml_vs_protonet.png'))
    print('[DONE]')


if __name__ == '__main__':
    main()
