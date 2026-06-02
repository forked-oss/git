# Application Security Review — git

**Scanned commit:** `59ff4886a579f4bc91e976fe18590b9ae02c7a08`
**Review date:** 2026-06-02

## Summary

**2** validated finding(s) at medium severity or above.

### 1. [MEDIUM] Gitweb grep search passes attacker-controlled text as git grep CLI flags

**Location:** `gitweb/gitweb.perl`

**Attacker:** Unauthenticated HTTP client with access to gitweb where search and grep are enabled

**Controlled input:** searchtext query parameter with values starting with - such as --threads=1000

**Attack path:** git_search_files passes searchtext as bare argv to git grep before --; git grep parse_options treats leading-dash values as flags

**Impact:** Denial of service against gitweb worker; potential unintended search scope beyond repository tree

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 2. [MEDIUM] Gitweb user-controlled regular expressions enable ReDoS

**Location:** `gitweb/gitweb.perl`

**Attacker:** Unauthenticated HTTP client with search enabled

**Controlled input:** searchtext when search_use_regexp is set

**Attack path:** Syntax validated only with eval qr; pattern applied in Perl and passed to git grep -E and git rev-list --extended-regexp --grep

**Impact:** CPU exhaustion ReDoS degrading or blocking gitweb for all users

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.
