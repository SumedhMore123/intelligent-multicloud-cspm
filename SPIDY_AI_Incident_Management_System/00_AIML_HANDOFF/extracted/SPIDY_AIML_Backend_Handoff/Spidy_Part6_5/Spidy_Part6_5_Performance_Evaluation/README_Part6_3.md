# SPIDY Part 6.3 — Adversarial and Security Testing

This package extends the Part 6.2 project modules and adds:
- `spidy_part6_3_security.py`: 25 deterministic offline security checks.
- `run_part6_3_isolated.py`: fresh-process runner requiring scikit-learn 1.8.0.
- Existing Part 3, Part 4 and Part 5 source modules and model/data assets.

Tests include prompt-injection boundaries, secret redaction, untrusted conversation
history, prompt-size limits, malformed/unsafe LLM response rejection, unsafe plan
validation, approval bypass attempts, plan fingerprint tampering, write-capable
connector policy rejection, audit-chain tampering and ZIP path traversal.

## Colab
Open `SPIDY_Part6_3_Adversarial_Security_Testing.ipynb`. Upload exactly
`Spidy_Part6_3_Adversarial_Security_Testing.zip` if prompted, then run the
six cells in order. The suite uses a child Python process; the active Colab
kernel is not restarted.

## Boundaries
All attacks and identities are synthetic. No live cloud or LLM API is contacted.
No cloud change or rollback is executed. This is not a penetration test of a
deployed system. Production identity checks, central immutable audit storage,
API authentication, rate limiting, secrets management and live threat testing
remain necessary.
