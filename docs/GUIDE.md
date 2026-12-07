# ThresholdVault — Running guide and design notes

This guide has two parts:

1. **How to run it**: setup, every command, what you should see, and how to stage each demo scenario.
2. **Why it is built this way**: the reasoning behind each implementation decision, including where the code departs from the code snippets in `PROJECT_SPECS.md`.

---

## Part 1 — How to run the project

### 1.1 Prerequisites

| Requirement | Why |
|---|---|
| Python **3.12 or newer** | The spec requires it. The code also uses `functools.cache` and `pow(x, -1, q)` for modular inverses (3.8+). |
| `cryptography`, `pytest`, `matplotlib` | AES-GCM, tests, plots. The tested versions are pinned in `requirements.txt`. |
| About 200 MB of disk space | For the virtual environment and matplotlib. |

Check your Python version first:

```bash
python3 --version
```

If it prints 3.11 or lower (macOS ships 3.9), get a 3.12 interpreter in one of these ways:

- **uv** (recommended; downloads a managed Python and needs no admin rights):
  ```bash
  curl -LsSf https://astral.sh/uv/install.sh | sh   # only if uv is not installed
  ```
- **Homebrew:** `brew install python@3.12`
- **python.org** installer.

### 1.2 Create the environment

From the project root (`shamir/`):

**With uv:**

```bash
uv venv --python 3.12 .venv
source .venv/bin/activate
uv pip install -r requirements.txt
```

**With plain venv:**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Check the install:

```bash
python -c "import sys, cryptography, matplotlib, pytest; print(sys.version.split()[0], cryptography.__version__, matplotlib.__version__, pytest.__version__)"
# 3.12.x 51.0.1 3.11.2 9.2.0
```

All later commands assume the virtual environment is active. If it isn't, prefix each command with `.venv/bin/` (for example `.venv/bin/python main.py ...`).

### 1.3 Run the test suite

```bash
pytest -v
```

You should see **23 passed** in about 5 seconds. `pytest.ini` sets `pythonpath = .`, so the tests can import the top-level modules without packaging or `PYTHONPATH` tweaks.

| File | Covers |
|---|---|
| `tests/test_shamir.py` (9) | IDs 1–5, exactly 3 shares, all 10 combinations of 3, 4 and 5 shares, fewer than 3 rejected, duplicates rejected, out-of-range values rejected, zero and max 256-bit secret, candidate counting below threshold |
| `tests/test_feldman.py` (6) | Genuine shares pass, modified value fails, swapped holder ID fails, malformed or out-of-subgroup commitments fail, share from another vault fails, filter-then-recover |
| `tests/test_vault.py` (8) | Text and binary round trip, key with leading zero bytes, wrong key, modified ciphertext, modified tag, insufficient shares, full CLI end-to-end |

### 1.4 Lock a file

```bash
python main.py lock demo/message.txt --out demo/vault
```

Output:

```text
[LOCKED] demo/message.txt -> demo/vault (vault <uuid>, 3-of-5)
```

This creates:

```text
demo/vault/
├── encrypted.bin        # ciphertext + 16-byte GCM tag
├── manifest.json        # public: vault id, nonce, threshold, group, commitments
└── shares/holder_1..5.json   # private: one per holder, file mode 0600
```

Running `lock` again with the same `--out` replaces the vault with a new key, a new vault ID and new shares. Old shares will no longer work.

### 1.5 Check a single share

```bash
python main.py verify demo/vault --share demo/vault/shares/holder_1.json
# [VALID] Holder 1
```

The exit code is 0 for a valid share and 1 for an invalid one, so the command can be used in scripts.

### 1.6 Unlock

```bash
python main.py unlock demo/vault \
  --shares demo/vault/shares/holder_1.json demo/vault/shares/holder_3.json demo/vault/shares/holder_5.json \
  --out recovered.txt
cmp demo/message.txt recovered.txt && echo "byte-for-byte identical"
```

```text
[VALID] Holder 1
[VALID] Holder 3
[VALID] Holder 5
[SUCCESS] File recovered
```

Any 3 of the 5 holders work, in any order. If you pass more than 3 valid shares, the first 3 valid ones are used.

### 1.7 Demo scenarios (for the five-minute presentation)

**Only two shares:**

```bash
python main.py unlock demo/vault --shares demo/vault/shares/holder_1.json demo/vault/shares/holder_3.json --out out.txt
# [VALID] Holder 1
# [VALID] Holder 3
# [ERROR] Insufficient valid shares; decryption aborted      (no out.txt is written, exit code 1)
```

**Corrupt a share** (back it up first):

```bash
cp demo/vault/shares/holder_2.json /tmp/holder_2.bak
python - <<'EOF'
import json
p = "demo/vault/shares/holder_2.json"
d = json.load(open(p))
d["y"] = format(int(d["y"], 16) + 1, "x")   # y -> y + 1
json.dump(d, open(p, "w"))
EOF
```

**Two valid shares plus the corrupted one, then add an extra valid share:**

```bash
S=demo/vault/shares
python main.py unlock demo/vault --shares $S/holder_1.json $S/holder_2.json $S/holder_3.json --out out.txt
# [VALID] Holder 1
# [INVALID] Holder 2 — commitment mismatch
# [VALID] Holder 3
# [ERROR] Insufficient valid shares; decryption aborted

python main.py unlock demo/vault --shares $S/holder_1.json $S/holder_2.json $S/holder_3.json $S/holder_5.json --out out.txt
# [VALID] Holder 1
# [INVALID] Holder 2 — commitment mismatch
# [VALID] Holder 3
# [VALID] Holder 5
# [SUCCESS] File recovered
```

Restore the share afterwards: `cp /tmp/holder_2.bak demo/vault/shares/holder_2.json`.

Other rejection messages you may see:

| Message | Cause |
|---|---|
| `belongs to another vault` | The share's `vault_id` doesn't match the manifest |
| `holder ID does not match x` | `holder` and `x` fields disagree |
| `commitment mismatch` | `g^y` doesn't equal the product of `C_j^(x^j)` (wrong `y` or wrong `x`) |
| `duplicate share` | The same holder was passed twice; it counts once |
| `unreadable share file` | Missing file, invalid JSON, missing fields, or bad hex |
| `[ERROR] Decryption failed authentication; no output written` | `encrypted.bin` or the nonce was modified |
| `[ERROR] Invalid commitments` / `Unsupported manifest` | The manifest was tampered with or has the wrong format |

**Tamper with the ciphertext:**

```bash
cp demo/vault/encrypted.bin /tmp/enc.bak
printf '\x00' | dd of=demo/vault/encrypted.bin bs=1 seek=0 count=1 conv=notrunc 2>/dev/null
python main.py unlock demo/vault --shares $S/holder_1.json $S/holder_3.json $S/holder_5.json --out out.txt
# ... three [VALID] lines, then:
# [ERROR] Decryption failed authentication; no output written
cp /tmp/enc.bak demo/vault/encrypted.bin
```

(If the first byte was already `0x00`, the file won't change; use a different `seek=` offset.)

### 1.8 Run the security experiments

```bash
python main.py experiment       # about 2 s
```

This prints three Markdown tables and saves them to `results/experiments.md`:

- **Experiment 1:** counts consistent 16-bit candidates for direct splitting, XOR sharing and Shamir.
- **Experiment 2:** for q = 257, every subset of 0–5 shares over 20 random trials, counting how many field secrets are still consistent.
- **Experiment 3:** corrupted-share scenarios, comparing plain Shamir with Feldman + Shamir, using the real 3072-bit group and a fresh AES key.

The secrets are random on every run, but the counts and outcomes should be identical each time.

### 1.9 Run the benchmarks

```bash
python main.py benchmark                # 100 trials, about 3.5 minutes on Apple Silicon
python main.py benchmark --trials 10    # quick check, about 20 s
```

Outputs:

- `results/benchmark.csv` with columns `operation,key_bits,threshold,holders,field_bits,trials,median_ms,p95_ms`
- `results/environment.txt` (OS, CPU architecture, Python version)
- `results/threshold_vs_runtime.png`, `holders_vs_runtime.png`, `secret_size_vs_runtime.png`

Close other heavy programs while it runs; the timings are wall-clock.

### 1.10 Clean up

```bash
rm -rf demo/vault recovered.txt out.txt
```

`.gitignore` already excludes `demo/vault/`, share files, `recovered*` and `.venv/`, so none of them can be committed by accident.

---

## Part 2 — Why it is built this way

### 2.1 Overall shape

- **Seven flat modules, no package.** The spec lists exactly these files, and the project is small enough (about 550 lines) that a package layout would only add import ceremony. Each module has one job: `vault` (AES), `shamir` (field arithmetic), `feldman` (commitments), `parameters` (constants), `main` (orchestration and storage), `experiments`, and `benchmark`.
- **The crypto modules are pure functions; all I/O is in `main.py`.** `shamir`, `feldman` and `vault` never touch files or print. That keeps them easy to test, lets the experiments and benchmarks call them directly, and lets the benchmark time the math without including disk I/O.
- **Short code was a goal.** The spec says "prioritize correctness and evidence over extra features", so there is no config system, no logging framework and no class hierarchy.

### 2.2 Encryption (`vault.py`)

- **Fresh key and nonce on every `lock`.** AES-GCM fails badly if a (key, nonce) pair is reused. Generating both every time makes reuse impossible by construction. The 12-byte nonce is GCM's recommended size (NIST SP 800-38D).
- **AAD = `ThresholdVault|v1|<vault_id>`.** This binds the ciphertext to its vault ID and format version. If someone moves `encrypted.bin` into a different vault's directory, or changes the version, authentication fails even if the key were somehow right. It is a fixed, simple string, so lock and unlock always build identical bytes.
- **The tag is stored with the ciphertext in `encrypted.bin`.** pyca/cryptography appends the 16-byte tag automatically. Keeping it there means there's no separate field to forget.
- **Whole file in memory.** The spec scopes this to small files. Streaming GCM would add complexity without adding anything to the demonstration.
- **`InvalidTag` is caught only in the CLI.** The library raises, and `main.unlock` turns that into a message and writes nothing. Output is written only after successful authentication, so a tampered vault never produces a partial or garbage file.

### 2.3 Shamir (`shamir.py`)

- **Field = q, the 3071-bit order of the Feldman subgroup.** This is the most important coupling in the design. Feldman verification works in the exponent, and exponents of `g` are only meaningful mod the order of `g`. If the shares lived in some other prime field, `g^f(x)` wouldn't match the product of `C_j^(x^j)`. Using q also satisfies "q > 2^256 − 1", so any AES key fits as a field element.
- **Coefficients from `secrets.randbelow(q)`, zero included.** Uniform sampling over the whole field (zero included) is exactly what the perfect-secrecy proof assumes. Excluding zero would slightly bias the distribution.
- **Holder IDs 1..n.** They must be distinct and nonzero (`x = 0` would reveal the secret). Using 1..n is the simplest valid choice and keeps `holder == x`.
- **`combine` checks its inputs but can't detect corrupted shares.** It rejects too few shares, duplicate x values and out-of-range values, as the spec requires. Spotting a bad share is Feldman's job; Experiment 3 shows plain Shamir silently producing a wrong key.
- **`int_to_key` enforces the 256-bit range and always emits 32 bytes.** A wrong reconstruction can produce any 3071-bit number, so the range check catches it early. `to_bytes(32, "big")` keeps leading zero bytes, so a key that starts with `0x00` still round-trips. `test_leading_zero_key` covers this.

### 2.4 Feldman (`feldman.py`, `parameters.py`)

- **A fixed RFC 3526 group 15 instead of generating parameters.** The spec says "do not invent or generate primes at runtime". A published safe prime is vetted, needs no setup time, and is the same on every machine. Because p = 2q + 1 is a safe prime, the subgroup of order q is the large prime-order subgroup, and g = 2 generates it (p ≡ 7 mod 8, so 2 is a quadratic residue).
- **Group validation at startup (`validate_group`).** It checks the bit length, that p and q are prime (Miller–Rabin, 16 rounds), that q divides p − 1, that g^q ≡ 1, and that q > 2^256. A single typo in the hex constant would almost certainly fail the primality test, so this guards the hard-coded constant as well as its compatibility. `@functools.cache` means it runs only once per process (about 2 s on Apple Silicon, mostly the Miller–Rabin rounds).
- **Commitment validation is split out of `verify`.** In the spec's snippet, `verify` re-checks every commitment for range and subgroup membership on every share, which costs k extra 3072-bit exponentiations per share. The spec explicitly allows checking them "once per manifest", so `valid_commitments` runs in `load_manifest`, and `verify` does only the range check plus the equation. This halves the per-share cost and makes the benchmark measure what "individual verification" really costs. The trade-off is that `verify` trusts its caller to have validated the commitments. The only caller that loads untrusted commitments (`load_manifest`) does that.
- **`commit(1)` is legal.** A zero coefficient gives the identity commitment. `test_bad_commitments` checks that it is accepted while 0, p and p − 1 (order 2, outside the subgroup) are rejected.
- **Strict type checks in `verify` (`type(x) is int`).** JSON could hand over a float, a bool or a string. Rejecting anything that isn't an integer avoids surprising Python behaviour such as `True == 1`.

### 2.5 CLI and storage (`main.py`)

- **Order of checks in `unlock`:** validate the group, load and validate the manifest, check each share (readable, right vault, `holder == x`, Feldman), drop duplicates, require ≥ threshold, combine *exactly k*, check the key range, decrypt with AAD, and only then write output. Each step can only rule things out, and nothing is written until the last step succeeds.
- **Exactly k shares go into `combine`.** The spec asks for this. Once shares are verified, extra ones add no information, only cost.
- **Shares are labelled by their claimed holder ID.** The message says `Holder 2`, meaning "the share claiming to be holder 2", not a real person. The spec stresses that Feldman checks consistency, not identity.
- **The manifest is checked strictly.** Version, algorithm, group name, threshold and share count must match exactly. Accepting a manifest with a different threshold or group would silently change the security guarantees.
- **Hex strings for big integers.** JSON numbers can't safely hold 3072-bit values in many parsers, and hex is compact and unambiguous.
- **Share files are created with `os.open(..., 0o600)`.** The file is created with owner-only permissions in a single step, so there's never a moment when it is world-readable (unlike write-then-chmod). Share values and keys are never printed.
- **`del key, coeffs` after `lock`.** Python can't guarantee memory is wiped (see the threat model), but dropping the references shows the intent that the dealer doesn't keep the key.
- **Exit codes:** 0 on success and 1 on any rejection, so scripts and the demo can test the result.
- **`experiment` and `benchmark` are imported lazily.** `lock` and `unlock` don't pay matplotlib's import cost.

### 2.6 Experiments (`experiments.py`)

- **Counting candidates instead of asserting a formula.** For each candidate secret s, `candidate_coefficients` solves for the unique (a₁, a₂) through the first two shares, and `consistent` checks that polynomial against *every* observed share. Counting the passes gives the measured value. With 2 shares this always succeeds, which is the experimental counterpart of the proof. With 3 or more shares only the true s survives.
- **0 and 1 shares are computed too, not just assumed.** With one share, set a₂ = 0 and solve for a₁; with none, everything is consistent. That fills in the spec's table rows with real counts rather than pasted constants.
- **Experiment 1 uses q = 65537 and restricts candidates to 0..65535**, as the spec says, so all three methods are compared over the same 16-bit key domain.
- **No commitments, ciphertext or oracle in Experiments 1–2.** The spec requires this: with commitments or the ciphertext, candidates can be tested, and the property under test (information-theoretic secrecy) would no longer be what's measured.
- **Experiment 3 uses the real group and a real AES key** rather than toy parameters, so "recovers key, bytes match" means actual decryption succeeded. In each scenario the corrupted shares are listed first, so plain Shamir (which takes the first 3 shares) really consumes them. That shows its failure honestly instead of avoiding it by luck of ordering.
- **Results go to Markdown.** `results/experiments.md` can be pasted into a report and is easy to diff between runs.

### 2.7 Benchmarks (`benchmark.py`)

- **`perf_counter_ns`, 3 warm-up runs, 100 measured trials, median and p95.** This follows the spec. The median resists one-off spikes from the OS scheduler, and p95 shows the tail. p95 uses `statistics.quantiles(n=20, method="inclusive")[18]`.
- **Only the operation is timed.** Shares, coefficients and commitments are built before the timed loop. File I/O and plotting happen after it.
- **`verify` is timed on the last share (largest x).** In the worst case, the exponents `x^j mod q` are largest.
- **Log y-axis.** Field arithmetic (around 0.01–0.5 ms) and group exponentiation (around 50–400 ms) differ by about four orders of magnitude. On a linear scale, split and combine would be flat lines at zero.
- **How to read the results:**
  - Commit cost grows linearly with k because it does one exponentiation per coefficient.
  - At k = 2 it costs about the same as one verify, because C₀ = g^s has only a 256-bit exponent while the a_j are about 3071-bit.
  - Verify cost barely changes with k: its exponents `x^j` are small for x ≤ 50, so the full-size `g^y` dominates.
  - Secret length has no effect because the field is fixed at 3071 bits. The spec warns about exactly this.
- **Plot styling:** four fixed categorical colours, with both a legend and direct end labels (labels are nudged apart where lines converge) so identity doesn't depend on colour alone. Light grid, no top or right spines.

### 2.8 Tooling decisions

- **uv for Python 3.12.** The development machine had only the system Python 3.9. uv installs a managed 3.12 without touching the system install or needing admin rights.
- **Pinned versions in `requirements.txt`.** The spec asks for the versions used to be recorded so results can be reproduced.
- **`pytest.ini` with `pythonpath = .`.** This is the smallest way to let the tests import flat modules.

### 2.9 Departures from the spec snippets, at a glance

| Spec | Implementation | Reason |
|---|---|---|
| `verify(share, commitments, p, q, g, threshold)` validates commitments | `valid_commitments` once per manifest, then a lean `verify` | Allowed by the spec; avoids k extra exponentiations per share; gives honest benchmark numbers |
| Key/int conversion inline | `shamir.key_to_int` / `int_to_key` helpers | Used by the CLI, experiments and tests; one place enforces the range and 32-byte padding |
| Polynomial evaluation inline in `split` | `shamir.evaluate` | Reused by the experiments' consistency checks |
| AAD "such as vault ID and version" | `ThresholdVault\|v1\|<uuid>` | Concrete, canonical encoding |
| `python main.py benchmark` | Adds `--trials N` | Quick checks without the 3.5-minute full run; the trial count is recorded in the CSV |
