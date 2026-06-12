# Application Security Review — git

**Scanned commit:** `59ff4886a579f4bc91e976fe18590b9ae02c7a08`
**Review date:** 2026-06-11 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.

## [MEDIUM] Gitweb grep search passes attacker text as git grep CLI flags

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated gitweb user
- **Controlled input:** searchtext starting with -
- **Attack path:** searchtext passed as bare argv before -- to git grep
- **Impact:** DoS and unintended search scope

## [MEDIUM] Gitweb user-controlled regular expressions enable ReDoS

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated gitweb user
- **Controlled input:** searchtext with search_use_regexp
- **Attack path:** Pattern used in Perl and git grep -E without timeout
- **Impact:** CPU exhaustion ReDoS

## [MEDIUM] git help shell command injection via man viewer cmd [NEW]

- **Location:** `builtin/help.c`
- **Attacker:** Malicious repo contributor
- **Controlled input:** man.viewer and man.<viewer>.cmd in .git/config
- **Attack path:** exec_man_cmd runs sh -c with unescaped cmd and page
- **Impact:** Arbitrary command execution as victim running git help
