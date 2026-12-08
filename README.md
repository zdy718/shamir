# ThresholdVault by Zi Dane Yan, Zhen Keat Chua & Ahmed Javed

A small educational CLI vault: a file is encrypted with AES-256-GCM, and the key is split
with Shamir secret sharing so that **any 3 of 5** holders can decrypt it. Feldman VSS
commitments (RFC 3526 group 15) let each share be checked before reconstruction.
**Not audited, not production cryptography.**

**Full step-by-step run instructions and the reasoning behind each design decision: [docs/GUIDE.md](docs/GUIDE.md).**

## Install

```bash
uv venv --python 3.12 .venv        # or: python3.12 -m venv .venv
source .venv/bin/activate
uv pip install -r requirements.txt  # (plain venv: python -m pip install ...) cryptography 51.0.1, pytest 9.2.0, matplotlib 3.11.2
```

## Usage

```bash
python main.py lock demo/message.txt --out demo/vault
python main.py verify demo/vault --share demo/vault/shares/holder_1.json
python main.py unlock demo/vault --shares demo/vault/shares/holder_{1,3,5}.json --out recovered.txt
python main.py experiment          # writes results/experiments.md
python main.py benchmark [--trials 100]   # writes results/benchmark.csv + 3 plots (~3.5 min)
pytest -v                          # 23 tests
```

`demo/vault/` keeps all shares together for testing only; real holders must store shares
privately and separately. Share files are written with mode 0600.

## Modules

| File | Role |
|---|---|
| `vault.py` | AES-256-GCM with fresh key/nonce; AAD = `ThresholdVault\|v1\|<vault_id>` |
| `shamir.py` | `split` (degree k−1 polynomial over F_q), `combine` (Lagrange at 0) |
| `feldman.py` | `commit` (C_j = g^a_j mod p), `valid_commitments`, `verify` |
| `parameters.py` | RFC 3526 3072-bit prime p, q = (p−1)/2, g = 2; Miller–Rabin validation |
| `main.py` | CLI, manifest/share storage, verify → filter → reconstruct → decrypt |
| `experiments.py` | Experiments 1–3 |
| `benchmark.py` | Experiment 4 (timings, CSV, plots) |

## Mathematics

- **Split:** f(x) = s + a₁x + a₂x² mod q, a₁, a₂ uniform; share i is (i, f(i)).
- **Combine:** s = Σ yᵢ Π_{j≠i} (−xⱼ)/(xᵢ−xⱼ) mod q.
- **Verify:** g^y ≡ Π C_j^(x^j) (mod p). Commitments are range- and subgroup-checked once per manifest.
- **Secrecy:** for any candidate s, two shares fix exactly one (a₁, a₂), each pair having
  probability 1/q², so P(S=s | Y₁,Y₂) = P(S=s). Two plain shares reveal nothing.
  With Feldman commitments (C₀ = g^s) or the ciphertext, secrecy is only computational.

## Results (measured, Apple Silicon arm64, macOS, Python 3.12.16)

See `results/experiments.md`. All measured counts match theory: direct splitting 16 candidates,
XOR 65,536, Shamir with 2 shares 65,536 (16-bit) / 257 (q=257), with 3+ shares exactly 1.
Feldman rejected every corrupted share and recovered whenever 3 valid shares remained;
plain Shamir silently produced a wrong key.

Benchmark medians (`results/benchmark.csv`, 100 trials): split and combine take 0.01–0.5 ms;
commitment generation takes ≈47 ms per coefficient (93 ms at k=3, 430 ms at k=10) and
verifying a single share takes ≈46–51 ms. These costs come from 3072-bit modular exponentiation.
Secret length (128/192/256 bits) has no visible effect because the field is fixed.

## Threat model

| Threat | Outcome |
|---|---|
| Ciphertext disclosed | AES-GCM computational confidentiality |
| 2 plain shares disclosed | Information-theoretic secrecy |
| 2 shares + commitments | Computational protection (key is uniformly random) |
| Corrupted share | Feldman rejects it against the trusted manifest |
| Modified ciphertext | GCM rejects; no output written |
| 2 holders unavailable | Remaining 3 reconstruct |
| 3 holders collude / manifest replaced / compromised dealer or host | Not protected |

Python can't guarantee that secrets are erased from memory. Feldman checks that a share is
consistent with the commitments. It doesn't prove who sent the share.

## References

Shamir (1979) *How to Share a Secret*; Feldman (1987) *A Practical Scheme for Non-interactive
VSS*; NIST SP 800-38D; RFC 3526; ZKDocs: Verifiable Secret Sharing; pyca/cryptography AEAD docs.
