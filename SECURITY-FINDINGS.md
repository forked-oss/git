# Application Security Review — git

**Scan commit:** `59ff4886a579f4bc91e976fe18590b9ae02c7a08`  
**Review date:** 2026-07-03 (PST)

No new findings this scan.

## Active findings inventory

| Severity | Location | Title |
|----------|----------|-------|
| medium | gitweb/gitweb.perl | Gitweb grep search passes attacker-controlled text as git grep CLI flags |
| medium | gitweb/gitweb.perl | Gitweb user-controlled regular expressions enable ReDoS |
| high | git-cvsserver.perl | git-cvsserver arbitrary file write via ../ path traversal in CVS commit |
| medium | git-cvsserver.perl | git-cvsserver shell injection via open(pipe, "\| $hook") with attacker-controlled CVSROOT path |
| medium | gitweb/gitweb.perl | Gitweb ref parameters allow git CLI flag injection |
| medium | gitweb/gitweb.perl | Gitweb stored XSS via unescaped repository clone and remote URLs |
| medium | gitweb/gitweb.perl | Gitweb CGI::Carp fatalsToBrowser exposes stack traces to unauthenticated clients |
| high | git-send-email.perl | git-send-email shell injection via sendemail.*Cmd config values |
| high | templates/hooks/pre-receive.sample | Shell injection via eval on client-controlled push options in pre-receive sample hook |
| medium | gitweb/gitweb.perl | Stored XSS via blob_plain serving attacker HTML inline with default prevent_xss disabled |
| high | git-cvsserver.perl | git-cvsserver Root path traversal bypasses repository allowlist |
| medium | gitweb/gitweb.perl | Gitweb stored XSS via unescaped README.html on project summary page |
| high | bundle-uri.c | Malicious bundle-uri enables client-side SSRF and local file read |

Findings tracked in automation memory (`git---flagged-vulnerabilities.json`).
