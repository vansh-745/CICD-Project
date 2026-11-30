"""Weight calibration and sensitivity analysis for the risk formula (no ML dependencies).

Labels come from an *independent* multiplicative risk-matrix rubric (different functional form from the
gate's additive formula), applied to real CVE ids/CVSS with frozen demo EPSS crossed with every service
context, plus seeded jitter. They are SYNTHETIC rubric labels, not analyst or incident data: the output
shows how well the additive weights can approximate a rubric and how stable decisions are when weights move.
Hard rules (secret, KEV-in-exposed-production) are excluded because they are rules, not scores.
"""
import json, math, random
from pathlib import Path
from releaseguard.demo import CVES, KEV_IDS

HAND = dict(S=30, T=25, E=20, B=25, C=-15); REVIEW, BLOCK = 40, 75
FEATURES = ('S', 'T', 'E', 'B', 'C')


def rubric(x, kev):
    """Risk matrix: likelihood x severity x consequence, in 0..1."""
    likelihood = .95 if kev else x['T']
    consequence = (.25 + .75 * (x['E'] + x['B']) / 2) * (1 - .5 * x['C'])
    m = x['S'] * (.3 + .7 * likelihood) * consequence
    return 'BLOCK' if m >= .42 else 'REVIEW' if m >= .17 else 'ALLOW'


def dataset(seed=7, jitter=12):
    rnd = random.Random(seed); ctx = json.loads(Path('config/contexts.json').read_text()); rows = []
    for cve, v in CVES.items():
        for svc, envs in ctx.items():
            for env, c in envs.items():
                if env == 'production' and cve in KEV_IDS and c['exposure'] > 0: continue  # hard-block rule, not scored
                for j in range(jitter):
                    k = 0 if j == 0 else 1
                    x = dict(S=min(1, max(0, v['cvss'] / 10 + k * rnd.gauss(0, .05))), T=min(1, max(0, v['epss'] + k * rnd.gauss(0, .08))),
                             E=min(1, max(0, c['exposure'] + k * rnd.gauss(0, .05))), B=min(1, max(0, c['impact'] + k * rnd.gauss(0, .05))),
                             C=min(1, max(0, c['control'] + k * rnd.gauss(0, .05))))
                    rows.append((cve, x, rubric(x, cve in KEV_IDS)))
    return rows


def decide(score): return 'BLOCK' if score >= BLOCK else 'REVIEW' if score >= REVIEW else 'ALLOW'
def linear(w, x): return max(0, min(100, sum(w[f] * x[f] for f in FEATURES)))
def agreement(w, rows): return sum(decide(linear(w, x)) == y for _, x, y in rows) / len(rows)
def unsafe(w, rows): return sum(decide(linear(w, x)) == 'ALLOW' and y != 'ALLOW' for _, x, y in rows)


def fit_threshold_heads(rows, steps=4000, lr=.5, l2=1e-3):
    """Two logistic heads (needs-attention, block) on [S,T,E,B,C]; returns weights/bias per head."""
    heads = {}
    for name, pos in (('review_or_worse', {'REVIEW', 'BLOCK'}), ('block', {'BLOCK'})):
        w = {f: 0. for f in FEATURES}; b = 0.
        for _ in range(steps):
            gw = {f: 0. for f in FEATURES}; gb = 0.
            for _, x, y in rows:
                p = 1 / (1 + math.exp(-(b + sum(w[f] * x[f] for f in FEATURES)))); e = p - (y in pos)
                for f in FEATURES: gw[f] += e * x[f]
                gb += e
            n = len(rows)
            for f in FEATURES: w[f] -= lr * (gw[f] / n + l2 * w[f])
            b -= lr * gb / n
        heads[name] = dict(w=w, b=b)
    return heads


def fitted_decide(heads, x):
    p = {k: 1 / (1 + math.exp(-(h['b'] + sum(h['w'][f] * x[f] for f in FEATURES)))) for k, h in heads.items()}
    return 'BLOCK' if p['block'] > .5 else 'REVIEW' if p['review_or_worse'] > .5 else 'ALLOW'


def sensitivity(rows):
    """Share of decisions that change when each weight moves +/-20% (one at a time)."""
    base = [decide(linear(HAND, x)) for _, x, _ in rows]; out = {}
    for f in FEATURES:
        for k in (.8, 1.2):
            w = dict(HAND); w[f] *= k
            out[f'{f}x{k}'] = round(sum(decide(linear(w, x)) != b for (_, x, _), b in zip(rows, base)) / len(rows), 4)
    return out


def main():
    rows = dataset(); rnd = random.Random(1); idx = list(range(len(rows))); rnd.shuffle(idx)
    cut = int(.7 * len(rows)); train = [rows[i] for i in idx[:cut]]; test = [rows[i] for i in idx[cut:]]
    heads = fit_threshold_heads(train)
    dist = {k: sum(y == k for _, _, y in rows) for k in ('ALLOW', 'REVIEW', 'BLOCK')}
    res = {'dataset': f'{len(rows)} synthetic rubric-labelled rows (8 real CVEs x 14 service contexts x jitter); not analyst or incident data',
           'label_distribution': dist, 'train': len(train), 'test': len(test),
           'hand_weights': {'agreement_test': round(agreement(HAND, test), 4), 'unsafe_auto_allows_test': unsafe(HAND, test), 'agreement_all': round(agreement(HAND, rows), 4)},
           'fitted_logistic': {'agreement_test': round(sum(fitted_decide(heads, x) == y for _, x, y in test) / len(test), 4),
                               'weights': {k: {f: round(v, 3) for f, v in h['w'].items()} | {'bias': round(h['b'], 3)} for k, h in heads.items()}},
           'sensitivity_decisions_changed': sensitivity(rows),
           'limitation': 'Labels are produced by an authored rubric; agreement shows approximation of that rubric only. Retrain on real reviewer outcomes before any tuning claim.'}
    Path('reports').mkdir(exist_ok=True); Path('reports/calibration.json').write_text(json.dumps(res, indent=2) + '\n'); print(json.dumps(res, indent=2))


if __name__ == '__main__': main()
