# Application Security Review Findings

Commit scanned: `59ff4886a579f4bc91e976fe18590b9ae02c7a08`

## 1. Medium: Gitweb grep search passes attacker-controlled text as git grep CLI flags

- Severity: Medium
- Primary location: `gitweb/gitweb.perl`
- Attacker: Unauthenticated HTTP client with access to gitweb where search and grep are enabled.
- Controlled input: `searchtext` query parameter with values starting with `-` such as `--threads=1000`.
- Attack path: `git_search_files` passes `searchtext` as bare argv to `git grep` before `--`; `git grep` `parse_options` treats leading-dash values as flags.
- Impact: Denial of service against gitweb worker; potential unintended search scope beyond repository tree.
- Remediation: Reject or escape `searchtext` values that begin with `-`, or pass the pattern only after `--`.

## 2. Medium: Gitweb user-controlled regular expressions enable ReDoS

- Severity: Medium
- Primary location: `gitweb/gitweb.perl`
- Attacker: Unauthenticated HTTP client with search enabled.
- Controlled input: `searchtext` when `search_use_regexp` is set.
- Attack path: Syntax validated only with `eval qr`; pattern applied in Perl and passed to `git grep -E` and `git rev-list --extended-regexp --grep`.
- Impact: CPU exhaustion ReDoS degrading or blocking gitweb for all users.
- Remediation: Enforce pattern complexity limits, timeouts, or disable user regex search by default.
