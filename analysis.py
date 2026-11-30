"""
Analysis script for: Threat Analysis of Static Merchant-Presented QR Payments
under Bangla QR: A Comparative Evaluation of STRIDE and MITRE ATT&CK.

Implements Section 3.6 (Analysis) of the proposal:
  RQ1 / H2  share of threats on physical/human DFD elements (binomial test)
  RQ2 / H1  direct ATT&CK coverage of STRIDE threats (binomial test),
            lenient-rule sensitivity, two-way gap list
  RQ3 / H3  risk ranking, top-5 incident overlap, re-scoring agreement,
            Spearman correlation
  Agreement Cohen's kappa between two coders (Section 3.4)

Uses only the Python standard library, so it runs anywhere with Python 3.8+.

Usage:
  python analysis.py                      # runs on the synthetic demo data
  python analysis.py --data data/real     # runs on your real coded data
  python analysis.py --data data/real --only agreement   # pilot: kappa only
"""

import argparse
import csv
import math
import os
from collections import Counter

# DFD elements counted as physical/human for H2 (proposal Table I / Appendix A.1)
PHYSICAL_HUMAN = {"E2", "D0", "F3", "F4", "F10"}
STRIDE = ["S", "T", "R", "I", "D", "E"]


# ---------------------------------------------------------------- statistics
def binom_pmf(k, n, p):
    return math.comb(n, k) * p**k * (1 - p) ** (n - k)


def binom_test_greater(k, n, p=0.5):
    """One-sided exact binomial test, H1: true proportion > p."""
    return sum(binom_pmf(i, n, p) for i in range(k, n + 1))


def binom_test_less(k, n, p=0.5):
    """One-sided exact binomial test, H1: true proportion < p."""
    return sum(binom_pmf(i, n, p) for i in range(0, k + 1))


def wilson_ci(k, n, z=1.959964):
    """Wilson 95% confidence interval for a proportion."""
    if n == 0:
        return (float("nan"), float("nan"))
    phat = k / n
    denom = 1 + z**2 / n
    centre = (phat + z**2 / (2 * n)) / denom
    half = z * math.sqrt(phat * (1 - phat) / n + z**2 / (4 * n**2)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def cohen_kappa(a, b, weights=None):
    """Cohen's kappa. weights=None (nominal) or 'quadratic' (ordinal)."""
    assert len(a) == len(b) and len(a) > 0
    cats = sorted(set(a) | set(b))
    idx = {c: i for i, c in enumerate(cats)}
    m = len(cats)
    n = len(a)
    obs = [[0] * m for _ in range(m)]
    for x, y in zip(a, b):
        obs[idx[x]][idx[y]] += 1
    row = [sum(obs[i]) for i in range(m)]
    col = [sum(obs[i][j] for i in range(m)) for j in range(m)]

    def w(i, j):
        if weights == "quadratic":
            return ((i - j) ** 2) / ((m - 1) ** 2) if m > 1 else 0.0
        return 0.0 if i == j else 1.0

    po = sum(w(i, j) * obs[i][j] for i in range(m) for j in range(m)) / n
    pe = sum(w(i, j) * row[i] * col[j] for i in range(m) for j in range(m)) / n**2
    return 1.0 if pe == 0 else 1 - po / pe


def rank(values):
    """Average ranks (handles ties), 1 = smallest."""
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            ranks[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return ranks


def spearman(x, y):
    rx, ry = rank(x), rank(y)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = math.sqrt(sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry))
    return float("nan") if den == 0 else num / den


# ---------------------------------------------------------------- helpers
def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(line for line in f if not line.startswith("#"))]
    return rows


def pct(k, n):
    return f"{k}/{n} = {100 * k / n:.1f}%" if n else "n/a"


def ci_str(k, n):
    lo, hi = wilson_ci(k, n)
    return f"95% CI [{100 * lo:.1f}%, {100 * hi:.1f}%]"


def header(title):
    print("\n" + "=" * 70 + f"\n{title}\n" + "=" * 70)


# ---------------------------------------------------------------- analyses
def rq1(threats):
    header("RQ1 / H2: Where do STRIDE threats concentrate?")
    n = len(threats)
    print(f"Total STRIDE threats: {n}\n")
    for field, label in [("element_id", "element"), ("trust_boundary", "trust boundary"), ("stride", "STRIDE category")]:
        c = Counter(t[field] for t in threats)
        print(f"By {label}: " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
    k = sum(t["element_id"] in PHYSICAL_HUMAN for t in threats)
    p = binom_test_greater(k, n)
    print(f"\nOn physical/human elements {sorted(PHYSICAL_HUMAN)}: {pct(k, n)}, {ci_str(k, n)}")
    print(f"One-sided exact binomial test vs 0.5 (H2: share > 0.5): p = {p:.4f}")
    print("H2 " + ("SUPPORTED" if k / n > 0.5 and p < 0.05 else "NOT SUPPORTED") + " at alpha = 0.05")


def rq2(threats, attack_only):
    header("RQ2 / H1: How much of STRIDE does ATT&CK Mobile cover?")
    n = len(threats)
    direct = sum(t["mapping"] == "direct" for t in threats)
    lenient = sum(t["mapping"] in ("direct", "partial") for t in threats)
    p = binom_test_less(direct, n)
    print(f"Direct coverage (main rule):    {pct(direct, n)}, {ci_str(direct, n)}")
    print(f"Lenient coverage (sensitivity): {pct(lenient, n)}, {ci_str(lenient, n)}")
    print(f"One-sided exact binomial test vs 0.5 (H1: coverage < 0.5): p = {p:.4f}")
    print("\nDirect coverage by STRIDE category:")
    for s in STRIDE:
        ts = [t for t in threats if t["stride"] == s]
        if ts:
            d = sum(t["mapping"] == "direct" for t in ts)
            print(f"  {s}: {pct(d, len(ts))}")
    stride_only = [t for t in threats if t["mapping"] == "none"]
    print(f"\nFound only by STRIDE (no ATT&CK mapping): {len(stride_only)}")
    for t in stride_only:
        print(f"  {t['threat_id']} [{t['element_id']}/{t['stride']}] {t['description']}")
    print(f"\nFound only by ATT&CK (relevant technique, no STRIDE threat): {len(attack_only)}")
    for a in attack_only:
        print(f"  {a['attack_id']} {a['technique_name']} (element {a['element_id']})")
    second_clause = len(attack_only) >= 1
    supported = direct / n < 0.5 and p < 0.05 and second_clause
    print("\nH1 " + ("SUPPORTED" if supported else "NOT SUPPORTED")
          + f" (coverage < 50% with p < 0.05: {direct / n < 0.5 and p < 0.05}; "
          f"at least one ATT&CK-only technique: {second_clause})")


def rq3(threats):
    header("RQ3 / H3: Risk ranking vs reported incidents")
    for t in threats:
        t["risk"] = int(t["likelihood"]) * int(t["impact"])
    # Tie-break rule from Section 3.5: risk, then impact, then element ID
    ranked = sorted(threats, key=lambda t: (-t["risk"], -int(t["impact"]), t["element_id"], t["threat_id"]))
    print("Top 5 threats:")
    hits = 0
    for t in ranked[:5]:
        inc = int(t["incident_count"])
        hits += inc > 0
        print(f"  {t['threat_id']} risk={t['risk']} incidents={inc}  {t['description']}")
    print(f"\nTop-5 threats seen in reported incidents: {hits}/5")
    print("H3 " + ("SUPPORTED" if hits >= 3 else "NOT SUPPORTED") + " (threshold: at least 3 of 5)")
    if all(t.get("risk_round2") for t in threats):
        r1 = [t["risk"] for t in threats]
        r2 = [int(t["risk_round2"]) for t in threats]
        print(f"\nRe-scoring stability (quadratic weighted kappa, round 1 vs 2): {cohen_kappa(r1, r2, 'quadratic'):.3f}")
    rho = spearman([t["risk"] for t in threats], [int(t["incident_count"]) for t in threats])
    print(f"Spearman rho (risk score vs incident frequency): {rho:.3f}")


def agreement(rows):
    header("Inter-coder agreement (Section 3.4)")
    for field in sorted({r["field"] for r in rows}):
        sub = [r for r in rows if r["field"] == field]
        k = cohen_kappa([r["coder_1"] for r in sub], [r["coder_2"] for r in sub])
        verdict = "OK" if k >= 0.6 else "BELOW THRESHOLD - revise codebook and re-code"
        print(f"  {field}: kappa = {k:.3f} over {len(sub)} items  -> {verdict}")


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", default=os.path.join(os.path.dirname(__file__), "data", "demo"),
                    help="folder with threats.csv, attack_only.csv, agreement.csv")
    ap.add_argument("--only", choices=["all", "agreement"], default="all",
                    help="'agreement' computes only inter-coder kappa (for the pilot)")
    args = ap.parse_args()

    agree_path = os.path.join(args.data, "agreement.csv")
    if args.only == "agreement":
        agreement(read_csv(agree_path))
        return

    threats = read_csv(os.path.join(args.data, "threats.csv"))
    attack_only = read_csv(os.path.join(args.data, "attack_only.csv"))

    if os.path.basename(os.path.normpath(args.data)) == "demo":
        print("*** DEMO RUN ON SYNTHETIC DATA - these numbers are NOT research results ***")

    rq1(threats)
    rq2(threats, attack_only)
    rq3(threats)
    if os.path.exists(agree_path):
        agreement(read_csv(agree_path))


if __name__ == "__main__":
    main()
