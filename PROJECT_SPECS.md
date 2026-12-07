# ThresholdVault

## Project specification and implementation plan

## 1. Overview

ThresholdVault is a small command-line file vault requiring any three of five key holders to decrypt a protected file. It encrypts files with AES-256-GCM, distributes the encryption key using Shamir’s Secret Sharing (SSS), and uses Feldman Verifiable Secret Sharing (VSS) to detect invalid shares.

The project demonstrates confidentiality, threshold availability, information-theoretic secrecy of plain Shamir shares, computational security of Feldman commitments, and authenticated encryption. Its primary contribution is the implementation and experimental evaluation of these mechanisms, not a production security service.

### Objectives

- Encrypt and recover arbitrary small files using AES-256-GCM.
- Implement Shamir secret sharing from scratch over a prime field.
- Reconstruct the AES key with any three of five valid shares.
- Demonstrate mathematically and experimentally that two plain Shamir shares reveal no information about the secret.
- Implement Feldman commitments and identify inconsistent shares.
- Compare direct splitting, XOR splitting, and Shamir sharing.
- Benchmark splitting, reconstruction, commitment generation, and verification.

### Scope

A local Python CLI, approximately 400–600 lines of implementation (an estimate, excluding tests and documentation). No frontend, database, networking, authentication service, Docker, or cloud infrastructure. The five holders are simulated with separate files. This is an educational prototype, not audited production cryptography.

## 2. Technology stack

| Technology | Purpose |
|---|---|
| Python 3.12+ | Main language; arbitrary-precision integers |
| cryptography | AES-GCM implementation |
| secrets | Secure random keys and polynomial coefficients |
| pow | Modular exponentiation and inverses |
| argparse | CLI |
| json, pathlib, uuid | Storage and vault identification |
| itertools | Threshold combination tests |
| time.perf_counter_ns, statistics, csv | Benchmarks and results |
| pytest | Automated testing |
| matplotlib | Benchmark plots |
| Git/GitHub | Version control |

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install cryptography pytest matplotlib
```

`requirements.txt` can list these three packages. Record the versions actually used in the final report for reproducibility.

## 3. Architecture

```mermaid
flowchart TD
    A[Original file] --> B[AES-256-GCM encryption]
    K[Random 256-bit AES key] --> B
    K --> S[Shamir splitting]
    S --> C[Feldman commitments]
    S --> H[Five separately distributed shares]
    B --> E[Encrypted file and nonce]
    H --> V[Verify supplied shares]
    C --> V
    V --> T{At least three valid shares?}
    T -->|Yes| R[Lagrange reconstruction]
    T -->|No| F[Reject]
    R --> D[AES-GCM authenticated decryption]
    E --> D
    D --> O[Recovered file]
```

**Lock:** Generate fresh key and nonce, encrypt, split key, create commitments, write ciphertext and manifest, distribute shares separately.

**Unlock:** Load trusted manifest and supplied shares, validate and verify them, require at least three distinct valid shares, reconstruct the key, authenticate and decrypt the file, then write plaintext only on success.

## 4. Repository structure

```text
ThresholdVault/
├── main.py              # CLI and orchestration
├── vault.py             # AES-GCM encryption/decryption
├── shamir.py            # Polynomial evaluation and interpolation
├── feldman.py           # Commitments and verification
├── parameters.py        # Fixed field/group parameters
├── experiments.py       # Security experiments
├── benchmark.py         # Timing and plots
├── tests/
│   ├── test_vault.py
│   ├── test_shamir.py
│   └── test_feldman.py
├── demo/                # Synthetic demonstration files
├── results/             # CSV results and plots
├── requirements.txt
├── README.md
└── .gitignore
```

Exclude real plaintext, private shares, generated vaults and virtual environments from version control. Commit only deliberately public synthetic fixtures and experiment results.

## 5. Cryptographic implementation

### 5.1 AES-256-GCM (`vault.py`)

Generate a fresh 32-byte AES key and 12-byte nonce for each encryption. Never reuse a nonce with the same key. The library appends the authentication tag to the ciphertext. Never write the raw key to disk.

```python
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(data: bytes, aad: bytes = b''):
    key = AESGCM.generate_key(bit_length=256)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, data, aad)
    return key, nonce, ciphertext


def decrypt(key, nonce, ciphertext, aad=b''):
    return AESGCM(key).decrypt(nonce, ciphertext, aad)
```

Use consistent associated data (AAD), such as a canonical encoding of the vault ID and format version. Catch `InvalidTag` at the CLI boundary and do not write output if authentication fails. Read small files into memory to keep the implementation simple.

### 5.2 Shamir Secret Sharing (`shamir.py`)

For threshold k=3, evaluate a degree-at-most-two polynomial over the prime field F_q:

$$f(x)=s+a_1x+a_2x^2\pmod q$$

Here s is the AES key interpreted as an integer, q is a prime greater than 2^256−1, and a1 and a2 are independently uniform field elements (including zero). Holder IDs are distinct nonzero field elements, 1 through 5.

```python
import secrets


def split(secret, threshold, count, q):
    if not 2 <= threshold <= count < q:
        raise ValueError('Invalid threshold or count')
    if not 0 <= secret < q:
        raise ValueError('Secret outside field')
    coefficients = [secret] + [secrets.randbelow(q)
                               for _ in range(threshold - 1)]
    shares = [(x, sum(a * pow(x, i, q)
                     for i, a in enumerate(coefficients)) % q)
              for x in range(1, count + 1)]
    return shares, coefficients
```

Reconstruct by Lagrange interpolation at zero:

$$s=\sum_{i=1}^{k}y_i\prod_{j\ne i}\frac{-x_j}{x_i-x_j}\pmod q$$

```python
def combine(shares, threshold, q):
    if len(shares) < threshold:
        raise ValueError('Insufficient shares')
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError('Duplicate shares')
    if any(not (0 < x < q and 0 <= y < q) for x, y in shares):
        raise ValueError('Invalid share')
    secret = 0
    for i, (xi, yi) in enumerate(shares):
        numerator, denominator = 1, 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                numerator = numerator * (-xj) % q
                denominator = denominator * (xi - xj) % q
        secret = (secret + yi * numerator * pow(denominator, -1, q)) % q
    return secret
```

The CLI should supply exactly k verified shares to reconstruction. Plain reconstruction assumes consistent shares and cannot identify corrupted inputs.

```python
secret = int.from_bytes(key, 'big')
# After reconstruction:
if not 0 <= secret < 2**256:
    raise ValueError('Reconstructed key outside AES-256 range')
key = secret.to_bytes(32, 'big')
```

Preserve leading zero bytes. Keep coefficients only temporarily for commitment generation.

### 5.3 Feldman VSS (`feldman.py`)

Use compatible fixed public parameters: prime p, prime subgroup order q dividing p−1, and generator g of order q modulo p. A suitable choice is the RFC 3526 group 15 (3072-bit MODP safe prime), with q=(p−1)/2 and g=2. Use the exact published prime and validate parameter compatibility; do not invent or generate primes at runtime. This field is also used for Shamir in the verifiable vault. Toy experiments use a separate small field.

Publish commitments to the coefficients:

$$C_j=g^{a_j}\pmod p$$

Verify each share independently:

$$g^{y_i}=\prod_{j=0}^{k-1}C_j^{x_i^j}\pmod p$$

```python
def commit(coefficients, p, g):
    return [pow(g, a, p) for a in coefficients]


def verify(share, commitments, p, q, g, threshold):
    x, y = share
    if not (0 < x < q and 0 <= y < q):
        return False
    if len(commitments) != threshold:
        return False
    if any(not (1 <= c < p) or pow(c, q, p) != 1
           for c in commitments):
        return False
    left = pow(g, y, p)
    right = 1
    for j, c in enumerate(commitments):
        right = right * pow(c, pow(x, j, q), p) % p
    return left == right
```

Validate commitments once per manifest in the actual CLI if desired. The identity commitment 1 is legitimate for a zero coefficient. Validate the vault ID, holder ID, expected threshold, group identifier, and duplicate shares. Commitments must come from a trusted manifest.

**Security distinction:** Plain Shamir shares provide information-theoretic secrecy below threshold. Feldman publishes C0=g^s, which allows candidate secrets to be checked. It therefore provides computational rather than information-theoretic secrecy in the presence of commitments. The encrypted file also allows candidate keys to be tested through GCM authentication. Use uniformly random AES keys, not passwords. The candidate-secret experiment must exclude both commitments and ciphertext.

## 6. CLI and storage

| Command | Purpose |
|---|---|
| lock | Encrypt and create shares |
| unlock | Verify, reconstruct, decrypt |
| verify | Check a supplied share |
| experiment | Run security experiments |
| benchmark | Measure performance |

```bash
python main.py lock demo/message.txt --out demo/vault
python main.py verify demo/vault --share demo/vault/shares/holder_1.json
python main.py unlock demo/vault --shares demo/vault/shares/holder_1.json demo/vault/shares/holder_3.json demo/vault/shares/holder_5.json --out recovered.txt
python main.py experiment
python main.py benchmark
pytest -v
```

These are proposed commands, not an existing executable implementation.

```text
demo/vault/
├── encrypted.bin
├── manifest.json
└── shares/
    ├── holder_1.json
    ├── holder_2.json
    ├── holder_3.json
    ├── holder_4.json
    └── holder_5.json
```

`manifest.json`:

```json
{
  "version": 1,
  "vault_id": "<unique UUID>",
  "algorithm": "AES-256-GCM",
  "threshold": 3,
  "share_count": 5,
  "nonce": "<hex nonce>",
  "group": "rfc3526-group15",
  "commitments": ["<hex C0>", "<hex C1>", "<hex C2>"]
}
```

`holder_1.json`:

```json
{
  "vault_id": "<matching UUID>",
  "holder": 1,
  "x": 1,
  "y": "<hex share value>"
}
```

Use hexadecimal strings for large integers. Store ciphertext and appended GCM tag in `encrypted.bin`. The demo directory layout is only for testing: actual holders must store shares privately and separately. Restrict share-file permissions where supported. Never log share values or keys.

Expected successful demonstration:

```text
[VALID] Holder 1
[VALID] Holder 3
[VALID] Holder 5
[SUCCESS] File recovered
```

With two valid shares and one corrupted share:

```text
[VALID] Holder 1
[INVALID] Holder 2 — commitment mismatch
[VALID] Holder 3
[ERROR] Insufficient valid shares; decryption aborted
```

With three valid shares and one invalid share, report the invalid share, discard it and recover the file. Identify the supplied share, not the real-world identity or intent of its sender.

## 7. Experimental evaluation

### Experiment 1: Direct splitting vs. XOR vs. Shamir

**Question:** How much information is exposed when one piece is unavailable, and what availability does each method offer?

Use a uniformly random 16-bit toy secret. Directly divide it into four 4-bit chunks. Remove one chunk and enumerate all 16 possible completions. For XOR, generate three independent random 16-bit masks and compute a fourth share so the XOR of all four equals the secret. Remove one share and show that every 16-bit candidate is compatible with a possible missing share.

```python
import secrets


def xor_split(secret, count, bits):
    shares = [secrets.randbits(bits) for _ in range(count - 1)]
    last = secret
    for share in shares:
        last ^= share
    return shares + [last]
```

| Method | Available pieces | Consistent 16-bit candidates |
|---|---|---:|
| Direct splitting | 3 of 4 | 16 |
| XOR sharing | 3 of 4 | 65,536 |
| Shamir (3 of 5) | 2 of 5 | 65,536 |
| Shamir (3 of 5) | 3 of 5 | 1 |

These are theoretical expectations, not measured results. For the 16-bit Shamir comparison, use prime q=65537 and restrict candidates to the 16-bit key domain.

Proper XOR sharing is perfectly secret with a missing share; its limitation is all-of-N availability, not confidentiality. Enumerating consistent candidates does not identify the actual secret without an external oracle. If testing candidate keys against a known ciphertext, use only synthetic toy keys and clearly distinguish this separate experiment from information-theoretic secrecy.

### Experiment 2: Information-theoretic secrecy

Use q=257, threshold 3 and five holders. Generate a uniformly random field secret. Observe only two shares (x1,y1), (x2,y2). For every candidate s from 0 to 256, solve for coefficients a1 and a2 by modular arithmetic, then evaluate the polynomial at both observed positions.

```python
def candidate_coefficients(s, share1, share2, q):
    x1, y1 = share1
    x2, y2 = share2
    r1 = (y1 - s) * pow(x1, -1, q) % q
    r2 = (y2 - s) * pow(x2, -1, q) % q
    a2 = (r2 - r1) * pow(x2 - x1, -1, q) % q
    a1 = (r1 - a2 * x1) % q
    return a1, a2
```

For each candidate, assert both observed share equations hold. Repeat with every pair of holders and multiple random trials. Then add a third share and verify only the original secret remains consistent.

| Shares available | Expected consistent field secrets |
|---|---:|
| 0 | 257 |
| 1 | 257 |
| 2 | 257 |
| 3–5 | 1 |

**Proof:** For any candidate secret, two distinct nonzero share positions uniquely determine the two remaining coefficients. Each coefficient pair occurs with probability 1/q² because both coefficients are sampled uniformly. Therefore the likelihood of observing the two shares is the same for every secret, and P(S=s | Y1,Y2)=P(S=s). For a uniform field secret this equals 1/257. Tests illustrate this proof but do not replace it.

Do not give the experiment Feldman commitments, ciphertext, or an authentication oracle. A real uniformly random 256-bit AES key has 2^256 possible values, all consistent with two plain shares.

### Experiment 3: Corrupted shares

Generate five valid shares, modify one value to (y+1) mod q, and compare plain reconstruction with Feldman filtering. Use fresh synthetic data.

| Scenario | Plain Shamir | Feldman + Shamir |
|---|---|---|
| Three valid | Recovers key | Recovers key |
| Two valid | Insufficient | Insufficient |
| Two valid, one corrupted | Wrong field secret | Reject invalid; abort |
| Three valid, one corrupted | No independent verification | Filter and recover |
| Three valid, two corrupted | No independent verification | Filter and recover |
| All corrupted | May reconstruct wrong or even coincidentally correct secret | Reject each inconsistent share |
| Modified ciphertext | GCM rejects | GCM rejects |

Record expected vs. observed outcomes, rejected holder IDs, and whether recovered bytes match the original. AES-GCM detects decryption/authentication failure but does not independently identify the faulty share.

### Experiment 4: Performance benchmarking

Measure split, combine, commitment generation, and individual verification separately using `time.perf_counter_ns()`. Use a few warmups and 100 measured trials per configuration (reduce repetitions if necessary and report the actual count). Keep file I/O and plotting outside the timed sections. Report median and 95th percentile, hardware, OS, Python version, and group size.

| Benchmark | Variable | Fixed conditions |
|---|---|---|
| A | Threshold 2, 3, 5, 10 | 20 holders; 256-bit secret |
| B | Holders 5, 10, 20, 50 | Threshold 3; 256-bit secret |
| C | Secret length 128, 192, 256 bits | Threshold 3; 5 holders; same field |

Combine exactly k shares. In benchmark C, fixed-field arithmetic dominates many operations, so changing only secret length may have little effect. Do not claim this measures different field sizes or AES encryption throughput. A field-size benchmark is optional and would require compatible vetted groups.

| Operation | Arithmetic-operation complexity |
|---|---|
| Shamir split | O(nk) |
| Shamir combine | O(k²) |
| Feldman commitments | O(k) modular exponentiations |
| Individual verification | O(k) modular exponentiations |
| Verify all shares | O(nk) modular exponentiations |
| AES encryption | O(file size) |

Actual costs depend on integer and modulus sizes. Save results as:

```csv
operation,key_bits,threshold,holders,field_bits,trials,median_ms,p95_ms
```

Produce `threshold_vs_runtime.png`, `holders_vs_runtime.png`, and `secret_size_vs_runtime.png`. Label axes and units clearly. Report actual results, not invented timings.

## 8. Automated tests

### Shamir

- [ ] Generate five distinct nonzero holder IDs.
- [ ] Reconstruct using exactly three shares.
- [ ] Verify all ten combinations of three out of five.
- [ ] Reconstruct from four and five consistent shares.
- [ ] Reject fewer than three shares.
- [ ] Reject duplicate IDs.
- [ ] Reject out-of-range field values.
- [ ] Recover zero and maximum 256-bit secrets.
- [ ] Check all candidate secrets below threshold.

### Feldman

- [ ] Verify all five genuine shares.
- [ ] Reject a modified share value.
- [ ] Reject an inconsistent modified holder ID (use a fixture where values differ).
- [ ] Reject malformed or out-of-subgroup commitments.
- [ ] Reject shares belonging to another vault.
- [ ] Recover after filtering invalid shares if three valid shares remain.

### AES and integration

- [ ] Encrypt/decrypt text.
- [ ] Encrypt/decrypt binary data.
- [ ] Preserve leading zero bytes in AES keys.
- [ ] Reject wrong key.
- [ ] Reject modified ciphertext.
- [ ] Reject modified authentication tag.
- [ ] Reject insufficient valid shares.
- [ ] Complete end-to-end lock/unlock and compare bytes.

Run `pytest -v`. These 23 proposed test cases are acceptance criteria, not completed tests.

## 9. Threat model and limitations

| Threat | Protection or limitation |
|---|---|
| Encrypted file disclosed | AES-GCM computational confidentiality |
| Two plain Shamir shares disclosed | Information-theoretic secrecy |
| Two shares and Feldman commitments disclosed | Computational protection for high-entropy secrets |
| Corrupted share | Feldman identifies inconsistency against trusted commitments |
| Modified ciphertext | GCM authentication |
| Two holders unavailable | Remaining three can reconstruct |
| Three authorized holders collude | Not protected by design |
| Manifest and commitments replaced | Requires an independent trusted manifest or authenticated distribution |
| Compromised dealer or decrypting host | Outside scope |
| Dealer retains key | Outside scope |

Python does not guarantee secure memory erasure. Share distribution, identity authentication, access control, and protection against malicious dealers or side-channel attacks are outside scope. Feldman checks consistency, not sender identity. The application must not be presented as production-ready security software.

## 10. Implementation schedule

| Stage | Tasks | Suggested day |
|---|---|---|
| 1 | Repository, dependencies, AES module | 1 |
| 2 | Shamir implementation and tests | 1–2 |
| 3 | Fixed parameters and Feldman verification | 2–3 |
| 4 | CLI and file storage | 3 |
| 5 | Security experiments | 3–4 |
| 6 | Benchmarks, integration tests and plots | 4–5 |
| 7 | README and presentation | 5 |

Estimated effort: 10–14 hours, depending on familiarity with finite-field arithmetic. This is a suggested plan, not a measured implementation time.

## 11. Five-minute demonstration

| Time | Demonstration |
|---|---|
| 0:00–0:30 | Explain 3-of-5 threshold vault |
| 0:30–1:00 | Encrypt a sample file |
| 1:00–1:30 | Show two-share rejection |
| 1:30–2:00 | Recover with three valid shares |
| 2:00–2:30 | Corrupt a share |
| 2:30–3:00 | Show Feldman identifying it and recovery with an extra valid share |
| 3:00–4:00 | Show candidate-secret comparisons |
| 4:00–4:30 | Show actual benchmark plots |
| 4:30–5:00 | Explain conclusions and limitations |

## 12. Final deliverables and definition of done

- [ ] Seven core Python modules and dependency list.
- [ ] Working local 3-of-5 vault with verification.
- [ ] Four reproducible experiments with recorded results.
- [ ] Automated tests passing, including every three-holder combination.
- [ ] Benchmark CSV and three graphs.
- [ ] README with installation, commands, mathematics, threat model and references.
- [ ] Demonstration with synthetic data and byte-for-byte recovered file.

The main conclusion should distinguish computational security, information-theoretic secrecy, threshold availability, and verifiable share integrity. Keep the project small and prioritize correctness and evidence over extra features.

## 13. References

1. Shamir, A. (1979). [How to Share a Secret](https://doi.org/10.1145/359168.359176). Communications of the ACM.
2. Feldman, P. (1987). [A Practical Scheme for Non-interactive Verifiable Secret Sharing](https://doi.org/10.1109/SFCS.1987.4).
3. NIST. [SP 800-38D: Recommendation for Block Cipher Modes of Operation: GCM and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final).
4. IETF. [RFC 3526: More Modular Exponential (MODP) Diffie-Hellman Groups for IKE](https://www.rfc-editor.org/rfc/rfc3526).
5. [ZKDocs: Verifiable Secret Sharing](https://www.zkdocs.com/docs/zkdocs/protocol-primitives/verifiable-secret-sharing/).
6. [Python cryptography: Authenticated Encryption](https://cryptography.io/en/latest/hazmat/primitives/aead/).

---

**Document status:** Implementation specification. Code snippets are illustrative building blocks; the CLI, tests, experiments, and benchmarks have not been implemented or executed as part of this document. The architecture intentionally uses a CLI and fixed group parameters to minimize scope.
