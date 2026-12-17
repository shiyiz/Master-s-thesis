"""
fewshot_eval.py — re-evaluate the saved few-shot checkpoints and keep the predictions
====================================================================================
The training scripts only store episode accuracy. To draw the same plots as
test.py (confusion matrices, Accuracy/Precision/Recall/F1/Detection-rate bars)
we need the actual predictions. This script:

  * loads the best checkpoints in results_v2\\{protonet,maml,IDS_protonet}
  * rebuilds exactly the same features (same loader / transform as training)
  * samples N meta-test episodes on the NOVEL classes from test.csv (real rows)
  * maps every query prediction back to its real class name and saves
        <model>\\eval_<tag>_<k>shot.json
    (confusion matrix, per-class P/R/F1, macro metrics, accuracy; IDS also
     Normal-vs-Attack confusion, detection rate, false-alarm rate)

No training happens here. Run it after the training scripts, then
plot_thesis_style.py draws the figures.

Usage:
  python fewshot_eval.py                     # all models, 1- and 5-shot, 400 episodes
  python fewshot_eval.py --episodes 1000 --device cuda
"""
import os, sys, json, random, argparse, importlib.util
from types import SimpleNamespace
import numpy as np
import torch
import torch.nn.functional as F
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from prepared_loader import DEFAULT_PREPARED, DEFAULT_RESULTS


def load_module(rel, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, rel))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def summarise(y_true, y_pred, class_names):
    labels = list(range(len(class_names)))
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0)
    return dict(classes=class_names, confusion_matrix=cm.tolist(),
                accuracy=float((np.asarray(y_true) == np.asarray(y_pred)).mean()),
                precision=float(p.mean()), recall=float(r.mean()), f1_score=float(f.mean()),
                per_class={c: dict(precision=float(p[i]), recall=float(r[i]), f1=float(f[i]),
                                   support=int(s[i])) for i, c in enumerate(class_names)})


def class_index(y, classes, need):
    out = {}
    for c in classes:
        idx = np.where(y == c)[0]
        if len(idx) >= need:
            out[c] = idx
    return out


def episodes_nway(X, y, novel_idx, n_way, k, q, n_ep, predict_fn, device):
    """Standard N-way episodes; returns true/pred as GLOBAL label indices."""
    cidx = class_index(y, novel_idx, k + q)
    valid = list(cidx)
    Xt = torch.tensor(X, dtype=torch.float32, device=device)
    yt, yp = [], []
    for _ in range(n_ep):
        chosen = random.sample(valid, n_way)
        sx, sy, qx, qy = [], [], [], []
        for loc, c in enumerate(chosen):
            perm = np.random.permutation(cidx[c])
            sx.append(Xt[perm[:k]]); sy += [loc] * k
            qx.append(Xt[perm[k:k + q]]); qy += [loc] * q
        sx, qx = torch.cat(sx), torch.cat(qx)
        sy = torch.tensor(sy, device=device)
        pred = predict_fn(sx, sy, qx, n_way).cpu().numpy()
        chosen = np.asarray(chosen)
        yt += list(chosen[np.asarray(qy)]); yp += list(chosen[pred])
    return np.asarray(yt), np.asarray(yp)


def proto_predict(model):
    def f(sx, sy, qx, n_way):
        with torch.no_grad():
            se, qe = model(sx), model(qx)
            protos = torch.stack([se[sy == c].mean(0) for c in range(n_way)])
            return torch.cdist(qe, protos).argmin(1)
    return f


def maml_predict(mod, model, inner_lr, inner_steps, device):
    def f(sx, sy, qx, n_way):
        fast = mod.inner_loop(model, sx, sy, inner_lr, inner_steps, device)
        with torch.no_grad():
            return mod.functional_forward(model, qx, fast).argmax(1)
    return f


def build_data(mod, prepared, mode, drop_port):
    a = SimpleNamespace(prepared=prepared, drop_port=drop_port, max_rows=None)
    return mod.load_and_preprocess(a, mode)


def run_nway(kind, mod, args, R, mode):
    sub = {'protonet': 'protonet', 'maml': 'maml'}[kind]
    prefix = {'protonet': 'protonet_iot', 'maml': 'maml_iot'}[kind]
    folder = os.path.join(R, sub)
    ck = os.path.join(folder, f'{prefix}_best_{mode}.pt')
    fr = os.path.join(folder, f'final_results_{mode}.json')
    if not (os.path.exists(ck) and os.path.exists(fr)):
        print(f'  skip {kind} {mode}: no checkpoint'); return
    res = json.load(open(fr))
    print(f'\n[{kind} {mode}] loading data ...')
    X_tr, y_tr, X_te, y_te, le, feats = build_data(mod, args.prepared, mode.replace('_hard', ''), res.get('drop_port', False))
    saved = json.load(open(os.path.join(folder, f'{sub}_feature_names_{mode}.json')))
    assert saved == list(feats), 'feature mismatch with training run'
    novel = (mod.NOVEL_CLASSES_10 if mode == '10class' else
             mod.NOVEL_CLASSES_54_HARD if mode == '54class_hard' else mod.NOVEL_CLASSES_54)
    novel_names = [c for c in le.classes_ if c in novel]
    novel_idx = list(le.transform(novel_names))
    n_way = res['n_way_test']
    dev = torch.device(args.device)
    if kind == 'protonet':
        model = mod.MLPEmbedding(len(feats)).to(dev)
    else:
        model = mod.MAMLClassifier(len(feats), n_way).to(dev)
    model.load_state_dict(torch.load(ck, map_location=dev)); model.eval()
    pred_fn = proto_predict(model) if kind == 'protonet' else \
        maml_predict(mod, model, args.inner_lr, args.inner_steps, dev)
    for k in args.shots:
        yt, yp = episodes_nway(X_te, y_te, novel_idx, n_way, k, args.q_query,
                               args.episodes, pred_fn, dev)
        loc = {g: i for i, g in enumerate(novel_idx)}
        out = summarise([loc[v] for v in yt], [loc[v] for v in yp], novel_names)
        out.update(model=kind, mode=mode, n_way=n_way, k_shot=k, episodes=args.episodes)
        path = os.path.join(folder, f'eval_{mode}_{k}shot.json')
        json.dump(out, open(path, 'w'), indent=2)
        print(f'  {n_way}-way {k}-shot  acc={out["accuracy"]:.4f}  macroF1={out["f1_score"]:.4f} → {path}')


def run_ids(mod, args, R):
    folder = os.path.join(R, 'IDS_protonet')
    ck = os.path.join(folder, 'IDS_protonet_best.pt')
    fr = os.path.join(folder, 'IDS_final_results.json')
    if not (os.path.exists(ck) and os.path.exists(fr)):
        print('  skip IDS: no checkpoint'); return
    res = json.load(open(fr))
    print('\n[IDS-ProtoNet] loading data ...')
    X_tr, y_tr, X_te, y_te, le, feats = build_data(mod, args.prepared, '54class', res.get('drop_port', False))
    dev = torch.device(args.device)
    model = mod.MLPEmbedding(len(feats)).to(dev)
    model.load_state_dict(torch.load(ck, map_location=dev)); model.eval()
    benign = list(le.transform([c for c in le.classes_ if c in mod.BENIGN_CLASSES]))
    attacks = list(le.transform([c for c in le.classes_ if c in mod.NOVEL_ATTACK_CLASSES]))
    Xt = torch.tensor(X_te, dtype=torch.float32, device=dev)
    for k in args.shots:
        bidx = class_index(y_te, benign, k + args.q_query)
        aidx = class_index(y_te, attacks, k + args.q_query)
        q = args.q_query
        bin_t, bin_p, cls_true, cls_pred = [], [], [], []
        for _ in range(args.episodes):
            atk = random.choice(list(aidx))
            chosen = list(bidx) + [atk]
            sx, sy, qx, qy = [], [], [], []
            for loc, c in enumerate(chosen):
                perm = np.random.permutation((bidx if loc < 3 else aidx)[c])
                sx.append(Xt[perm[:k]]); sy += [loc] * k
                qx.append(Xt[perm[k:k + q]]); qy += [loc] * q
            pred = proto_predict(model)(torch.cat(sx), torch.tensor(sy, device=dev),
                                        torch.cat(qx), 4).cpu().numpy()
            qy = np.asarray(qy)
            bin_t += list((qy == 3).astype(int)); bin_p += list((pred == 3).astype(int))
            # attack queries: which attack was it, and was it flagged
            cls_true += [atk] * int((qy == 3).sum())
            cls_pred += list((pred[qy == 3] == 3).astype(int))
        bin_t, bin_p = np.asarray(bin_t), np.asarray(bin_p)
        out = summarise(bin_t, bin_p, ['Normal', 'Attack'])
        tn, fp, fn, tp = np.asarray(out['confusion_matrix']).ravel()
        out.update(model='IDS-ProtoNet', k_shot=k, episodes=args.episodes,
                   detection_rate=float(tp / max(tp + fn, 1)),
                   false_alarm_rate=float(fp / max(fp + tn, 1)),
                   per_attack_detection={le.classes_[a]: float(np.mean(
                       [p for t, p in zip(cls_true, cls_pred) if t == a]))
                       for a in sorted(set(cls_true))})
        # binary precision/recall/F1 on the Attack class (not macro) for the IDS view
        p, r, f, _ = precision_recall_fscore_support(bin_t, bin_p, average='binary', zero_division=0)
        out.update(precision=float(p), recall=float(r), f1_score=float(f))
        path = os.path.join(folder, f'eval_ids_{k}shot.json')
        json.dump(out, open(path, 'w'), indent=2)
        print(f'  4-way {k}-shot  acc={out["accuracy"]:.4f}  DR={out["detection_rate"]:.4f}  '
              f'FAR={out["false_alarm_rate"]:.4f} → {path}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--prepared', default=DEFAULT_PREPARED)
    ap.add_argument('--results', default=DEFAULT_RESULTS)
    ap.add_argument('--episodes', type=int, default=400)   # same as the paper (Table 6/7)
    ap.add_argument('--shots', type=int, nargs='+', default=[1, 5])
    ap.add_argument('--q_query', type=int, default=15)
    ap.add_argument('--inner_lr', type=float, default=0.01)
    ap.add_argument('--inner_steps', type=int, default=5)
    ap.add_argument('--device', default='cpu')
    ap.add_argument('--seed', type=int, default=42)
    args = ap.parse_args()
    random.seed(args.seed); np.random.seed(args.seed); torch.manual_seed(args.seed)

    proto = load_module('ProtoNet/protonet_iot_v2.py', 'protonet_v2')
    maml = load_module('MAML/maml_iot_v2.py', 'maml_v2')
    ids = load_module('ProtoNet/IDS_protonet_v2.py', 'ids_v2')
    run_nway('protonet', proto, args, args.results, '54class')
    run_nway('maml', maml, args, args.results, '54class')
    run_nway('protonet', proto, args, args.results, '54class_hard')
    run_ids(ids, args, args.results)
    print('\n[DONE]')


if __name__ == '__main__':
    main()
