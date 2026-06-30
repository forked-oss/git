# Security Review — 2026-06-30

Commit scanned: `59ff4886a579f4bc91e976fe18590b9ae02c7a08`

## New findings (this scan)

### Medium: Gitweb stored XSS via unescaped README.html on project summary page

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Repository maintainer or anyone with filesystem write access under `$projectroot` for a mirrored repository
- **Attack path:** `git_summary()` calls `insert_file()` on `$projectroot/$project/README.html` when `$prevent_xss` defaults to 0; content is streamed without `esc_html`
- **Impact:** Stored XSS against gitweb viewers (session theft, CSRF) when victims open the project summary page
- **Remediation:** Enable `$prevent_xss` by default, or HTML-escape/sanitize `README.html` content before inclusion

## Previously reported findings (12 total in tracker)

Includes gitweb grep flag injection, ReDoS, git-cvsserver path traversal and shell injection, ref parameter flag injection, stored XSS via clone URLs and blob_plain, CGI::Carp stack trace disclosure, git-send-email shell injection, and pre-receive sample hook eval injection.
