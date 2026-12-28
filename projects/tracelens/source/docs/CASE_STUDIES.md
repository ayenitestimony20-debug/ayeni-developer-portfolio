# Synthetic investigation case studies

All identities, addresses, systems and log events below are fabricated for training. They do not describe a real organization or incident.

## Case 1 — SSH failures followed by a successful authentication

**Observed:** the fixture records five failed password authentications for `root` from `203.0.113.44`, followed by a successful public-key authentication for the same account and source IP. TraceLens raises `TL-SSH-001` and `TL-AUTH-003`.

**Why investigate:** the sequence could be an approved administrator recovering access, automation retrying with stale credentials, or an unauthorized source eventually authenticating. The logs provided do not identify the source owner or key fingerprint.

**Evidence still needed:** source IP ownership, SSH key fingerprint, asset criticality, administrator confirmation through a trusted channel, and endpoint/session activity after the successful logon.

**Example disposition:** Inconclusive pending source and account-owner verification. Do not claim compromise solely from this synthetic sequence.

## Case 2 — New account followed by privileged group membership

**Observed:** Windows Event ID 4720 records creation of `temp.vendor`; Event ID 4728 later records adding that identity to `Domain Admins`. TraceLens raises `TL-WIN-004` and `TL-WIN-005`.

**Why investigate:** a temporary vendor account receiving broad administrative membership is a high-impact access change. It may also be a legitimate, approved onboarding or maintenance action.

**Evidence still needed:** the change ticket, actor identity, sponsor, intended access scope, expiration date, group membership before and after the change, and subsequent logons.

**Example disposition:** Suspicious — investigate until the change owner and approval are verified. The sample does not prove the account was used maliciously.

## Case 3 — Repeated requests to sensitive web paths

**Observed:** one synthetic source makes repeated 401/403/404 requests to paths such as `/.env`, `/.git/config`, `/wp-config.php`, `/admin` and `/backup/`. TraceLens raises `TL-WEB-006`.

**Why investigate:** the sequence resembles directory/path enumeration. All sample responses are denied or not found; the fixture provides no evidence that a sensitive file was returned.

**Evidence still needed:** full proxy/WAF logs, request IDs, response bodies or sizes, any 200/3xx responses, upstream application logs and routing configuration.

**Example disposition:** Suspicious probing observed; no successful access demonstrated by the supplied sample.
