# Application Security Review

Commit: `59ff4886a579f4bc91e976fe18590b9ae02c7a08`  
Branch: `cursor/application-security-review-7b43`

## Findings

### 1. [Medium] Gitweb grep search passes attacker-controlled text as git grep CLI flags

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated HTTP client with gitweb search+grep enabled
- **Controlled input:** searchtext starting with -
- **Attack path:** git_search_files passes searchtext as bare argv before --
- **Impact:** DoS and unintended search scope
- **Remediation:** Use -- separator and validate searchtext

### 2. [Medium] Gitweb user-controlled regular expressions enable ReDoS

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated HTTP client with search enabled
- **Controlled input:** searchtext when search_use_regexp is set
- **Attack path:** Pattern applied in Perl and git grep -E without timeout
- **Impact:** CPU exhaustion ReDoS
- **Remediation:** Add timeouts and pattern limits
