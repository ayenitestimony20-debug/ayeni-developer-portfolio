# Verification plan

## Automated checks

- Password login and rejection of invalid credentials.
- JWT signature, issuer, audience and expiry validation.
- Tenant isolation for object reads and search results.
- Server-side administrator-only audit access.
- Profile update rejects role and tenant properties.
- Secure search treats injection strings as data.
- Local lab runner reproduces the deliberately vulnerable behaviour and verifies the hardened route rejects it.
- Lab routes are hidden when disabled; production mode cannot start with lab mode enabled.
- JavaScript syntax, Python compilation and Docker build run in CI.

## OWASP mapping

The demonstrations reference OWASP API Security Top 10 (2023): API1 (BOLA), API2 (Broken Authentication), API3 (Broken Object Property Level Authorization), API5 (Broken Function Level Authorization), and CWE-89 for the SQL injection case. SQL injection is not presented as an OWASP API Security Top 10 (2023) category. The mapping is educational, not a claim that this sample verifies every requirement in those categories.

## Evidence interpretation

A `PASS` means the test reproduced the expected vulnerable response in the intentionally insecure route and confirmed that the hardened route blocked the same scenario. It does not mean a real external API is secure, nor does it substitute for manual security assessment.
