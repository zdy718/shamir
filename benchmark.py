"""Experiment 4: timing of split, combine, commit and single-share verification."""
import csv
import platform
import secrets
import statistics
import sys
import time
from pathlib import Path

import feldman
import shamir
from parameters import G, P, Q

FIELDS = ["operation", "key_bits", "threshold", "holders", "field_bits", "trials", "median_ms", "p95_ms"]
OPS = ["split", "combine", "commit", "verify"]
COLORS = ["#257de0", "#f47230", "#00b894", "#f2a600"]
CONFIGS = {  # name: (variable, x label, [(key_bits, threshold, holders)])
    "threshold_vs_runtime": ("threshold", "Threshold k (20 holders, 256-bit secret)",
                             [(256, k, 20) for k in (2, 3, 5, 10)]),
    "holders_vs_runtime": ("holders", "Holders n (threshold 3, 256-bit secret)",
                           [(256, 3, n) for n in (5, 10, 20, 50)]),
    "secret_size_vs_runtime": ("key_bits", "Secret length in bits (threshold 3, 5 holders)",
                               [(b, 3, 5) for b in (128, 192, 256)]),
}


def measure(fn, trials, warmup=3):
    for _ in range(warmup):
        fn()
    ms = []
    for _ in range(trials):
        t = time.perf_counter_ns()
        fn()
        ms.append((time.perf_counter_ns() - t) / 1e6)
    return statistics.median(ms), statistics.quantiles(ms, n=20, method="inclusive")[18]


def bench(bits, k, n, trials):
    secret = secrets.randbits(bits)
    shares, coeffs = shamir.split(secret, k, n, Q)
    comms = feldman.commit(coeffs, P, G)
    fns = {"split": lambda: shamir.split(secret, k, n, Q),
           "combine": lambda: shamir.combine(shares[:k], k, Q),
           "commit": lambda: feldman.commit(coeffs, P, G),
           "verify": lambda: feldman.verify(shares[-1], comms, P, Q, G)}
    rows = []
    for op in OPS:
        med, p95 = measure(fns[op], trials)
        rows.append(dict(operation=op, key_bits=bits, threshold=k, holders=n, field_bits=Q.bit_length(),
                         trials=trials, median_ms=round(med, 4), p95_ms=round(p95, 4)))
    return rows


def plot(name, var, xlabel, rows):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(7, 4.5))
    ends = []
    for op, color in zip(OPS, COLORS):
        pts = [(r[var], r["median_ms"]) for r in rows if r["operation"] == op]
        xs, ys = zip(*pts)
        ax.plot(xs, ys, marker="o", markersize=6, linewidth=2, color=color, label=op)
        ends.append((ys[-1], op, xs[-1]))
    last_offset, last_y = None, None
    for y, op, x in sorted(ends):  # nudge end labels apart where lines converge
        off = 0 if last_y is None or y / last_y > 1.6 else last_offset + 11
        ax.annotate(op, (x, y), xytext=(6, off), textcoords="offset points",
                    va="center", fontsize=9, color="#333333")
        last_offset, last_y = off, y
    ax.set_yscale("log")
    ax.set_xticks([r[var] for r in rows if r["operation"] == "split"])
    ax.set_xlabel(xlabel)
    ax.set_ylabel("Median runtime (ms, log scale)")
    ax.set_title(f"{name.replace('_', ' ').capitalize()} — 3071-bit field, median of {rows[0]['trials']} trials")
    ax.grid(True, which="major", color="#e5e5e5", linewidth=0.8)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.legend(frameon=False, loc="center right")
    fig.tight_layout()
    fig.savefig(f"results/{name}.png", dpi=150)
    plt.close(fig)


def run(trials=100):
    Path("results").mkdir(exist_ok=True)
    env = f"{platform.platform()} | {platform.machine()} | Python {sys.version.split()[0]}"
    print(f"Environment: {env}\nGroup: RFC 3526 group 15 (p 3072-bit, q {Q.bit_length()}-bit), trials={trials}")
    all_rows = []
    for name, (var, xlabel, configs) in CONFIGS.items():
        rows = [r for cfg in configs for r in bench(*cfg, trials)]
        for r in rows:
            print(f"{name:24} {r['operation']:8} bits={r['key_bits']:3} k={r['threshold']:2} "
                  f"n={r['holders']:2}  median={r['median_ms']:9.4f} ms  p95={r['p95_ms']:9.4f} ms")
        plot(name, var, xlabel, rows)
        all_rows += rows
    with open("results/benchmark.csv", "w", newline="") as f:
        w = csv.DictWriter(f, FIELDS)
        w.writeheader()
        w.writerows(all_rows)
    Path("results/environment.txt").write_text(env + "\n")
    print("Saved results/benchmark.csv, results/environment.txt and three plots")


if __name__ == "__main__":
    run(int(sys.argv[1]) if len(sys.argv) > 1 else 100)
