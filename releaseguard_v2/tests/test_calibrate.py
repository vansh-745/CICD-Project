from scripts import calibrate as cal


def test_dataset_is_deterministic_and_excludes_hard_rule_cases():
    a, b = cal.dataset(), cal.dataset()
    assert [(c, y) for c, _, y in a] == [(c, y) for c, _, y in b] and len(a) > 1000
    assert {y for _, _, y in a} == {'ALLOW', 'REVIEW', 'BLOCK'}


def test_hand_weights_match_the_gate_formula():
    from releaseguard.engine import Finding
    from types import SimpleNamespace as NS
    from releaseguard.engine import score
    f = Finding(id='CVE-2024-6387', location='img', severity=8.1, kind='vulnerability', epss=.2031, source='trivy')
    r, _ = score(f, NS(exposure=1, impact=1, control=0))
    x = dict(S=.81, T=.2031, E=1, B=1, C=0)
    assert abs(cal.linear(cal.HAND, x) - r) < 1e-6


def test_fit_and_sensitivity_run():
    rows = cal.dataset(jitter=2)
    heads = cal.fit_threshold_heads(rows, steps=150)
    assert heads['review_or_worse']['w']['T'] > 0 > heads['review_or_worse']['w']['C']
    assert all(0 <= v <= 1 for v in cal.sensitivity(rows).values())
