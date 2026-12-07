# Phase 9 Defect Register

| ID | Severity | Status | Description | Evidence |
|---|---|---|---|---|
| P9-001 | Medium | Fixed | Public registration was not disabled by default | Added environment-gated registration and regression test |
| P9-002 | Medium | Fixed | API responses lacked standard security headers | Added and tested security headers |
| P9-003 | High | Blocked | AIML artifacts/runtime do not produce a verified available state | 1 backend test remains failed with `available=false` |
| P9-004 | High | Blocked | Tenant/account scoping is absent from the domain model | Global authenticated reads are not tenant-scoped |
| P9-005 | High | Blocked | Gemini integration is not configured | Backend status reports `degraded_not_configured` |
| P9-006 | High | Blocked | Scanner execution lacks worker/provider credentials | Queuing is implemented; execution is not verified |
