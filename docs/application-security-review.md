# Application Security Review

Commit: `59ff4886a579f4bc91e976fe18590b9ae02c7a08`  
Branch: `cursor/application-security-review-116d`

## Findings

### 1. [Medium] Gitweb grep search passes attacker-controlled text as git grep CLI flags

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated HTTP client with access to gitweb where search and grep are enabled
- **Controlled input:** `searchtext` query parameter with values starting with `-`, such as `--threads=1000`
- **Attack path:** `git_search_files` passes `searchtext` as bare argv to `git grep` before `--`; `git grep` `parse_options` treats leading-dash values as flags.
- **Impact:** Denial of service against the gitweb worker; potential unintended search scope beyond the repository tree.
- **Remediation:** Use `--` before user input or reject `searchtext` values that begin with `-`.

### 2. [Medium] Gitweb user-controlled regular expressions enable ReDoS

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated HTTP client with search enabled
- **Controlled input:** `searchtext` when `search_use_regexp` is set
- **Attack path:** Syntax is validated only with `eval qr`; pattern is applied in Perl and passed to `git grep -E` and `git rev-list --extended-regexp --grep`.
- **Impact:** CPU exhaustion (ReDoS) degrading or blocking gitweb for all users.
- **Remediation:** Enforce timeout/length limits, use safe regex engines, or disable user regex search on untrusted instances.
