# Security Review — 2026-07-01

Commit scanned: `59ff4886a579f4bc91e976fe18590b9ae02c7a08`

**Findings:** 13 (1 new in this scan)

## New findings (this scan)

### High: Malicious bundle-uri enables client-side SSRF and local file read

- **Location:** `bundle-uri.c`
- **Attacker:** Malicious git remote operator or anyone controlling fetch.bundleuri or clone --bundle-uri
- **Attack path:** copy_uri_to_file fetches HTTP(S) via git-remote-https or copies file:// paths with copy_file without host allowlist during fetch_bundle_uri
- **Impact:** SSRF to internal networks and cloud metadata plus arbitrary local file read as the git process user

## All tracked findings

- **Medium:** Gitweb grep search passes attacker-controlled text as git grep CLI flags
- **Medium:** Gitweb user-controlled regular expressions enable ReDoS
- **High:** git-cvsserver arbitrary file write via ../ path traversal in CVS commit
- **High:** git-cvsserver shell injection via open(pipe, "| $hook") with attacker-controlled CVSROOT path
- **High:** Gitweb ref parameters allow git CLI flag injection
- **High:** Gitweb stored XSS via unescaped repository clone and remote URLs
- **Medium:** Gitweb CGI::Carp fatalsToBrowser exposes stack traces to unauthenticated clients
- **High:** git-send-email shell injection via sendemail.*Cmd config values
- **High:** Shell injection via eval on client-controlled push options in pre-receive sample hook
- **High:** Stored XSS via blob_plain serving attacker HTML inline with default prevent_xss disabled
- **High:** git-cvsserver Root path traversal bypasses repository allowlist
- **High:** Gitweb stored XSS via unescaped README.html on project summary page
- **High:** Malicious bundle-uri enables client-side SSRF and local file read
