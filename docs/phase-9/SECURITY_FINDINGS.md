# Phase 9 Security Findings

## HIGH - Public registration should remain disabled

**Location:** backend authentication registration route

**Finding:** Public registration could create authenticated accounts in a deployment where no tenant or account scoping existed.

**Action taken:** Public registration is now disabled by default and requires `SPIDY_REGISTRATION_ENABLED=true` explicitly. The setting is environment-only.

**Residual risk:** The domain model does not contain tenant/organization relationships. Account and finding reads should receive tenant scoping in a future architecture change before registration is enabled.

## MEDIUM - Security response headers

The application now sets:

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy`
- `Content-Security-Policy`

## LOW - Synthetic secret-shaped test value

A synthetic AWS-style access-key-shaped value exists in a backend test. It is test data and does not represent a real credential. It should remain explicitly named as synthetic if tests are expanded.

## Secret scan

A high-confidence tracked-source scan found no live Gemini key, private key, database password, or real cloud credential. The synthetic test value was the only match.
