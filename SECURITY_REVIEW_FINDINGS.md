# Application Security Review Findings

**Repository:** git
**Commit:** `59ff4886a579f4bc91e976fe18590b9ae02c7a08`
**Branch:** `cursor/application-security-review-df00`
**Scan date:** 2026-06-03 (scheduled review)

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [Medium] Gitweb grep search passes attacker-controlled text as git grep CLI flags

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated HTTP client with gitweb search and grep enabled
- **Controlled input:** `searchtext` query parameter with values starting with `-`, e.g. `--threads=1000`
- **Attack path:** `git_search_files` passes `searchtext` as bare argv to `git grep` before `--`; `git grep` treats leading-dash values as flags.
- **Impact:** Denial of service against gitweb worker; potential unintended search scope beyond repository tree.
- **Remediation:** Use `--` before user patterns or reject `searchtext` values starting with `-`.

## 2. [Medium] Gitweb user-controlled regular expressions enable ReDoS

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated HTTP client with search enabled
- **Controlled input:** `searchtext` when `search_use_regexp` is set
- **Attack path:** Syntax validated only with `eval qr`; pattern applied in Perl and passed to `git grep -E` and `git rev-list --extended-regexp --grep`.
- **Impact:** CPU exhaustion ReDoS degrading or blocking gitweb for all users.
- **Remediation:** Timeout/limit regex evaluation; use safe search modes or server-side pattern restrictions.
