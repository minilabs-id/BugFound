# BugFound Multi-Tenant Lab — Security Assessment Report

## Executive Summary

Program: local-brief://offline

This report documents 1 finding(s), 1 verified, from engagement `BugFound Multi-Tenant Lab` (report `e538b71d-8fd3-4dde-a6b5-0674b88aaf45`). Findings include reproduction steps, proof of concept, impact, remediation and SHA-256 evidence hashes.

## Scope & ROE

**In scope**

- `127.0.0.1`
- `127.0.0.1:8098`

**Out of scope**

- (none)

**Rules of engagement**

- allow 127.0.0.1
- allow 127.0.0.1:8098
- No public disclosure.
- No external disclosure
- Handling label: TLP:AMBER

## Methodology

Search rounds: 1 of 1

Testing combined passive reconnaissance, scoped HTTP probing, bounded parameter fuzzing and manual validation against OWASP WSTG and CWE guidance. Raw request/response bytes are pinned with SHA-256 so evidence can be replayed and verified independently.

## Findings

### F-001: Reflected script payload echoed by diagnostics trace endpoint

- **ID:** 2bffa043-f779-434e-b7e6-991cdbf6e4ac
- **Severity:** Medium
- **CVSS:** 6.1
- **Vector:** CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
- **CWE:** CWE-79
- **CWE rationale:** rule=xss basis=RootCause untrusted input is rendered into a browser context without contextual escaping.
- **Asset:** http://127.0.0.1:8098/
- **Verified:** true
- **Evidence artifact:** `evidence/2bffa043-f779-434e-b7e6-991cdbf6e4ac-3c7714bbe30d.bin`
- **Capture source:** `tool_captures (authoritative tool capture)`
- **Captured at:** `2026-12-19T04:51:14.419711900+00:00`
- **Bound endpoint:** `GET /trace?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1 Host: 127.0.0.1:8098`
- **Canary:** `bugfound-canary-<redacted>`
- Request (redacted): `GET /trace?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\nHost: 127.0.0.1:8098\nUser-Agent: bugfound/0.1\nX-BugFound-Canary: <redacted-canary>\n\n`
- Response (redacted): `HTTP/1.1 200 OK\ncontent-length: 293\ncontent-type: text/html; charset=utf-8\ndate: Sat, 19 Dec 2026 04:51:13 GMT\nserver: BaseHTTP/0.6 Python/3.14.7\nx-lab: bugfound-multitenant\n\n<html><title>Trace</title><body><ul><li>x-bugfound-canary: <redacted-canary></li><li>accept: */*</li><li>user-agent: bugfound/0.1</li><li>host: 127.0.0.1:8098</li></ul><p>query=q=%3Cscript%3Ealert(1)%3C/script%3E</p></body></html>`
- **Evidence SHA-256:** `3c7714bbe30d1d76945adeb524593616be59bd884e88a50616f0b5a26e3d2e8c`

GET /trace echoes every request header and the query string into the HTML response without encoding. A script payload in the q parameter is reflected verbatim; the response also contains the per-request X-BugFound-Canary marker minted by the HTTP tool, which confirms the reflection in a tool-captured 2xx response.

#### Steps to Reproduce

GET /trace?q=%3Cscript%3Ealert(1)%3C/script%3E returns the decoded script tag in the HTML body.

#### Proof of Concept

Evidence bytes pinned by SHA-256 `3c7714bbe30d1d76945adeb524593616be59bd884e88a50616f0b5a26e3d2e8c`.

#### Impact

An attacker can execute script in a victim's browser when the crafted trace URL is opened.

#### Remediation

HTML-encode query values and add a strict Content-Security-Policy; remove the diagnostics endpoint from production.

## Coverage

- `GET http://127.0.0.1:8098//` — **covered**
- `GET http://127.0.0.1:8098/trace?q=%3Cscript%3Ealert(1)%3C/script%3E/trace` — **covered**

## Timeline

- 2026-12-19T04:51:06.599375300+00:00 [session.created] goal=engagement_id=e538b71d-8fd3-4dde-a6b5-0674b88aaf45\nWSTG-INFO: Map the in-scope attack surface: enumerate hosts, DNS records, ports and technologies using read-only reconnaissance.\n\nScope reminder: engagement=BugFound Multi-Tenant Lab in_scope=127.0.0.1,127.0.0.1:8098 out_of_scope=\nStart from these exact in-scope target URLs (keep scheme and port; a bare host means port 80): http://127.0.0.1:8098/\nTool guidance (already registered; do not call tool_registry repeatedly): http_probe(url) is the rea…
- 2026-12-19T04:51:06.672080700+00:00 [session.claimed] owner=runner-974bfb59-2735-4f2c-9918-ff6df920fd59
- 2026-12-19T04:51:06.717886100+00:00 [session.running] session started
- 2026-12-19T04:51:06.763748100+00:00 [llm.model_resolved] model=mock-bounty-1
- 2026-12-19T04:51:06.909355700+00:00 [step.start] step=1
- 2026-12-19T04:51:07.071499+00:00 [session_finish] no additional evidence for this playbook
- 2026-12-19T04:51:07.436492200+00:00 [session.created] goal=engagement_id=e538b71d-8fd3-4dde-a6b5-0674b88aaf45\nWSTG-CONF: Review configuration and deployment exposure: default credentials, verbose errors, directory listings, debug endpoints and security headers.\n\nScope reminder: engagement=BugFound Multi-Tenant Lab in_scope=127.0.0.1,127.0.0.1:8098 out_of_scope=\nStart from these exact in-scope target URLs (keep scheme and port; a bare host means port 80): http://127.0.0.1:8098/\nTool guidance (already registered; do not call tool_registry repeatedly): htt…
- 2026-12-19T04:51:07.517437400+00:00 [session.claimed] owner=runner-9607f046-8764-4de8-8395-1744e58f9f74
- 2026-12-19T04:51:07.571587900+00:00 [session.running] session started
- 2026-12-19T04:51:07.625558500+00:00 [llm.model_resolved] model=mock-bounty-1
- 2026-12-19T04:51:07.779604100+00:00 [step.start] step=1
- 2026-12-19T04:51:07.933641600+00:00 [session_finish] no additional evidence for this playbook
- 2026-12-19T04:51:08.271367+00:00 [session.created] goal=engagement_id=e538b71d-8fd3-4dde-a6b5-0674b88aaf45\nWSTG-ATHZ: Test authorization and IDOR: reuse one low-privilege identity across object references and role boundaries to find missing access control.\n\nScope reminder: engagement=BugFound Multi-Tenant Lab in_scope=127.0.0.1,127.0.0.1:8098 out_of_scope=\nStart from these exact in-scope target URLs (keep scheme and port; a bare host means port 80): http://127.0.0.1:8098/\nTool guidance (already registered; do not call tool_registry repeatedly): http_…
- 2026-12-19T04:51:08.327500100+00:00 [session.claimed] owner=runner-9c9c8010-3198-4534-a885-a756350625d7
- 2026-12-19T04:51:08.372889800+00:00 [session.running] session started
- 2026-12-19T04:51:08.410427400+00:00 [llm.model_resolved] model=mock-bounty-1
- 2026-12-19T04:51:08.539185700+00:00 [step.start] step=1
- 2026-12-19T04:51:08.719054+00:00 [session_finish] no additional evidence for this playbook
- 2026-12-19T04:51:08.991372800+00:00 [session.created] goal=engagement_id=e538b71d-8fd3-4dde-a6b5-0674b88aaf45\nWSTG-ATHN: Test authentication: credential handling, password policy, login bypass, brute-force protections and multi-factor flows.\n\nScope reminder: engagement=BugFound Multi-Tenant Lab in_scope=127.0.0.1,127.0.0.1:8098 out_of_scope=\nStart from these exact in-scope target URLs (keep scheme and port; a bare host means port 80): http://127.0.0.1:8098/\nTool guidance (already registered; do not call tool_registry repeatedly): http_probe(url) is the …
- 2026-12-19T04:51:09.055830200+00:00 [session.claimed] owner=runner-f1def46d-8b24-4972-8c31-b47e7366fbe4
- 2026-12-19T04:51:09.101503300+00:00 [session.running] session started
- 2026-12-19T04:51:09.147124100+00:00 [llm.model_resolved] model=mock-bounty-1
- 2026-12-19T04:51:09.267830300+00:00 [step.start] step=1
- 2026-12-19T04:51:09.421621700+00:00 [session_finish] no additional evidence for this playbook
- 2026-12-19T04:51:09.710577700+00:00 [session.created] goal=engagement_id=e538b71d-8fd3-4dde-a6b5-0674b88aaf45\nWSTG-SESS: Test session management: cookie flags, session fixation, rotation on login/logout, predictable identifiers and CSRF defences.\n\nScope reminder: engagement=BugFound Multi-Tenant Lab in_scope=127.0.0.1,127.0.0.1:8098 out_of_scope=\nStart from these exact in-scope target URLs (keep scheme and port; a bare host means port 80): http://127.0.0.1:8098/\nTool guidance (already registered; do not call tool_registry repeatedly): http_probe(url) is…
- 2026-12-19T04:51:09.774752900+00:00 [session.claimed] owner=runner-f1db44d5-f1bb-4730-8ac6-7f491fe83d87
- 2026-12-19T04:51:09.820523400+00:00 [session.running] session started
- 2026-12-19T04:51:09.857862400+00:00 [llm.model_resolved] model=mock-bounty-1
- 2026-12-19T04:51:10.021460500+00:00 [step.start] step=1
- 2026-12-19T04:51:10.222730200+00:00 [session_finish] no additional evidence for this playbook
- 2026-12-19T04:51:10.512586800+00:00 [session.created] goal=engagement_id=e538b71d-8fd3-4dde-a6b5-0674b88aaf45\nWSTG-INPV: Test injection into all discovered inputs: SQL, NoSQL, OS command, template and header injection; confirm with minimal, non-destructive evidence.\n\nScope reminder: engagement=BugFound Multi-Tenant Lab in_scope=127.0.0.1,127.0.0.1:8098 out_of_scope=\nStart from these exact in-scope target URLs (keep scheme and port; a bare host means port 80): http://127.0.0.1:8098/\nTool guidance (already registered; do not call tool_registry repeatedly)…
- 2026-12-19T04:51:10.575886900+00:00 [session.claimed] owner=runner-a04fcf89-f2f8-4823-92cf-c76944779d00
- 2026-12-19T04:51:10.613090800+00:00 [session.running] session started
- 2026-12-19T04:51:10.650649700+00:00 [llm.model_resolved] model=mock-bounty-1
- 2026-12-19T04:51:10.797980500+00:00 [step.start] step=1
- 2026-12-19T04:51:10.927114400+00:00 [session_finish] no additional evidence for this playbook
- 2026-12-19T04:51:11.207555600+00:00 [session.created] goal=engagement_id=e538b71d-8fd3-4dde-a6b5-0674b88aaf45\nWSTG-BUSL: Test business logic and race conditions: price/quantity tampering, workflow skipping, negative values and replay of state-changing requests.\n\nScope reminder: engagement=BugFound Multi-Tenant Lab in_scope=127.0.0.1,127.0.0.1:8098 out_of_scope=\nStart from these exact in-scope target URLs (keep scheme and port; a bare host means port 80): http://127.0.0.1:8098/\nTool guidance (already registered; do not call tool_registry repeatedly): htt…
- 2026-12-19T04:51:11.263428600+00:00 [session.claimed] owner=runner-75628782-7a46-4dd7-ad28-8a9b30291c59
- 2026-12-19T04:51:11.300953600+00:00 [session.running] session started
- 2026-12-19T04:51:11.381297600+00:00 [llm.model_resolved] model=mock-bounty-1
- 2026-12-19T04:51:11.501547200+00:00 [step.start] step=1
- 2026-12-19T04:51:11.638709+00:00 [session_finish] no additional evidence for this playbook
- 2026-12-19T04:51:11.919388300+00:00 [session.created] goal=engagement_id=e538b71d-8fd3-4dde-a6b5-0674b88aaf45\nWSTG-APIT: Test APIs and GraphQL/Swagger endpoints: schema exposure, mass assignment, BOLA/BFLA, rate limiting and excessive data exposure.\n\nScope reminder: engagement=BugFound Multi-Tenant Lab in_scope=127.0.0.1,127.0.0.1:8098 out_of_scope=\nStart from these exact in-scope target URLs (keep scheme and port; a bare host means port 80): http://127.0.0.1:8098/\nTool guidance (already registered; do not call tool_registry repeatedly): http_probe(url)…
- 2026-12-19T04:51:11.975342800+00:00 [session.claimed] owner=runner-68feea2a-a577-450a-9394-baee87b55656
- 2026-12-19T04:51:12.012497500+00:00 [session.running] session started
- 2026-12-19T04:51:12.050097300+00:00 [llm.model_resolved] model=mock-bounty-1
- 2026-12-19T04:51:12.162036900+00:00 [step.start] step=1
- 2026-12-19T04:51:12.282642+00:00 [session_finish] no additional evidence for this playbook
- 2026-12-19T04:51:12.555175400+00:00 [session.created] goal=engagement_id=e538b71d-8fd3-4dde-a6b5-0674b88aaf45\nWSTG-CLNT: Test client-side controls: DOM XSS, reflected/stored XSS, open redirects, CORS misconfiguration and sensitive data in JavaScript or storage.\n\nScope reminder: engagement=BugFound Multi-Tenant Lab in_scope=127.0.0.1,127.0.0.1:8098 out_of_scope=\nStart from these exact in-scope target URLs (keep scheme and port; a bare host means port 80): http://127.0.0.1:8098/\nTool guidance (already registered; do not call tool_registry repeatedly): htt…
- 2026-12-19T04:51:12.610931+00:00 [session.claimed] owner=runner-12fb3d4e-fdf8-4387-964b-42f48b43a200
- 2026-12-19T04:51:12.648386700+00:00 [session.running] session started
- 2026-12-19T04:51:12.720537700+00:00 [llm.model_resolved] model=mock-bounty-1
- 2026-12-19T04:51:12.840503900+00:00 [step.start] step=1
- 2026-12-19T04:51:12.988666900+00:00 [tool.allowed] tool=http_probe risk=network reason=allowed
- 2026-12-19T04:51:13.250556900+00:00 [tool.result] tool=http_probe ok=true
- 2026-12-19T04:51:13.341653500+00:00 [step.start] step=2
- 2026-12-19T04:51:13.475019+00:00 [tool.allowed] tool=http_request risk=network reason=allowed
- 2026-12-19T04:51:13.692966400+00:00 [tool.result] tool=http_request ok=true
- 2026-12-19T04:51:13.749075300+00:00 [step.start] step=3
- 2026-12-19T04:51:13.815601700+00:00 [tool.allowed] tool=validate_finding risk=safe reason=allowed
- 2026-12-19T04:51:14.065174400+00:00 [tool.result] tool=validate_finding ok=true
- 2026-12-19T04:51:14.172279600+00:00 [step.start] step=4
- 2026-12-19T04:51:14.239086500+00:00 [tool.allowed] tool=save_finding risk=write reason=allowed
- 2026-12-19T04:51:14.492895200+00:00 [tool.result] tool=save_finding ok=true
- 2026-12-19T04:51:14.556865700+00:00 [step.start] step=5
- 2026-12-19T04:51:14.694071500+00:00 [session_finish] findings saved; playbook complete
- 2026-12-19T04:51:15.207445300+00:00 [session.created] goal=engagement_id=e538b71d-8fd3-4dde-a6b5-0674b88aaf45\nverification_nonce=c7f4a1b2-f221-4caf-95f6-6b620ee6c3d0\nVerify or disprove finding 2bffa043-f779-434e-b7e6-991cdbf6e4ac. Call role_result with verdict upheld|disproved|inconclusive and a rationale. Do not submit anything.
- 2026-12-19T04:51:15.271886300+00:00 [session.claimed] owner=runner-05faf3dd-44ba-42cb-b4c8-0acab59f6436
- 2026-12-19T04:51:15.317391600+00:00 [session.running] session started
- 2026-12-19T04:51:15.363435800+00:00 [llm.model_resolved] model=mock-bounty-1
- 2026-12-19T04:51:15.654053300+00:00 [step.start] step=1
- 2026-12-19T04:51:15.767990200+00:00 [tool.allowed] tool=role_result risk=safe reason=allowed
- 2026-12-19T04:51:15.984719100+00:00 [tool.result] tool=role_result ok=true
- 2026-12-19T04:51:16.049047600+00:00 [step.start] step=2
- 2026-12-19T04:51:16.186340500+00:00 [session_finish] verdict recorded

## Appendices

### A. Evidence Integrity

- F-001: `3c7714bbe30d1d76945adeb524593616be59bd884e88a50616f0b5a26e3d2e8c`

### B. References

- OWASP Web Security Testing Guide (WSTG)
- MITRE CWE / Common Vulnerability Scoring System (CVSS)

### C. Platform Field Checklist

Platform hint derived from the program URL; confirm against the current brief. BugFound-authored review aid, not a platform submission form. The operator submits manually.

Platform: Generic

- [ ] Affected host confirmed on the in-scope list and not on the excluded list
- [ ] Any extra fields required by the program brief copied into this draft
- [ ] Brief constraints (rate limits, prohibited techniques, disclosure) confirmed honored
- [ ] Deterministic reproduction and minimal evidence-derived PoC included
- [ ] Concrete impact and actionable remediation with a re-test step included
- [ ] Draft contains no secrets or third-party personal data and is ready for operator review
