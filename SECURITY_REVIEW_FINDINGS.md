# Application Security Review Findings

Commit scanned: `59ff4886a579f4bc91e976fe18590b9ae02c7a08`

## 1. Medium: Gitweb grep search passes attacker-controlled text as git grep CLI flags

- Severity: Medium
- Primary location: `gitweb/gitweb.perl`
- Attacker: Unauthenticated HTTP client with access to a gitweb instance where search and grep are enabled.
- Controlled input: `searchtext` query parameter (minimum length 2; no validation that it is not a flag).
- Attack path: Grep search requests pass `$searchtext` as a bare argv element to `git grep` before `--`. Values starting with `-` are parsed as real flags by `git grep`, enabling thread explosion or alternate search modes.
- Impact: Denial of service against the gitweb worker; potential unintended search scope beyond the repository tree.
- Remediation: Insert `--` before the pattern and reject `searchtext` values matching `/^-/` or containing control characters.

## 2. Medium: Gitweb user-controlled regular expressions enable ReDoS

- Severity: Medium
- Primary location: `gitweb/gitweb.perl`
- Attacker: Unauthenticated HTTP client with search enabled.
- Controlled input: `searchtext` when `search_use_regexp` is set.
- Attack path: Syntax is validated only with `eval { qr/$search_regexp/; 1 }`, which does not bound match time. The pattern is applied in Perl and passed to `git grep -E` / `git rev-list --extended-regexp --grep=`.
- Impact: CPU exhaustion (ReDoS), degrading or blocking gitweb for all users.
- Remediation: Disallow regexp search for anonymous users, cap pattern length/complexity, or run searches under a timeout/resource limit.
