# ThresholdVault experiment results

## Experiment 1: Direct splitting vs. XOR vs. Shamir (16-bit toy secret)

| Method | Available pieces | Consistent 16-bit candidates (measured) | Expected |
|---|---|---|---|
| Direct splitting | 3 of 4 | 16 | 16 |
| XOR sharing | 3 of 4 | 65536 | 65536 |
| Shamir (3 of 5) | 2 of 5 | 65536 | 65536 |
| Shamir (3 of 5) | 3 of 5 | 1 | 1 |

XOR is perfectly secret with one share missing, but needs all 4 pieces (all-of-N availability).

## Experiment 2: Information-theoretic secrecy (q=257, 3-of-5, 20 trials)

| Shares available | Subsets tested | Consistent secrets (measured) | Expected | True secret always consistent |
|---|---|---|---|---|
| 0 | 20 | [257] | 257 | True |
| 1 | 100 | [257] | 257 | True |
| 2 | 200 | [257] | 257 | True |
| 3 | 200 | [1] | 1 | True |
| 4 | 100 | [1] | 1 | True |
| 5 | 20 | [1] | 1 | True |

## Experiment 3: Corrupted shares (RFC 3526 group 15, fresh 256-bit key)

| Scenario | Plain Shamir (first 3 supplied) | Feldman + Shamir | Rejected holder IDs |
|---|---|---|---|
| Three valid | recovers key, bytes match | recovers key, bytes match | - |
| Two valid | insufficient | insufficient; abort | - |
| Two valid, one corrupted | wrong secret (GCM rejects) | insufficient; abort | [2] |
| Three valid, one corrupted | wrong secret (GCM rejects) | recovers key, bytes match | [2] |
| Three valid, two corrupted | wrong secret (out of key range) | recovers key, bytes match | [2, 4] |
| All corrupted | wrong secret (GCM rejects) | insufficient; abort | [1, 2, 3, 4, 5] |
| Modified ciphertext | GCM rejects | GCM rejects | - |

Plain Shamir cannot tell which share is bad; GCM only detects that the key is wrong.

