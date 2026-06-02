# Application Security Review — git

**Scanned commit:** `59ff4886a579f4bc91e976fe18590b9ae02c7a08`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-0a64`

## Summary

This review documents **2** validated finding(s) at medium severity or above.

## 1. [MEDIUM] Gitweb grep search passes attacker-controlled text as git grep CLI flags

**Location:** `gitweb/gitweb.perl`

**Attacker:** Unauthenticated HTTP client with gitweb search and grep enabled

**Controlled input:** searchtext query parameter with values starting with -

**Attack path:** git_search_files passes searchtext as bare argv to git grep before --; parse_options treats leading-dash values as flags

**Impact:** DoS against gitweb worker; potential unintended search scope

**Remediation:** Use -- separator and reject or escape leading-dash searchtext

## 2. [MEDIUM] Gitweb user-controlled regular expressions enable ReDoS

**Location:** `gitweb/gitweb.perl`

**Attacker:** Unauthenticated HTTP client with search enabled

**Controlled input:** searchtext when search_use_regexp is set

**Attack path:** Pattern applied in Perl and passed to git grep -E and git rev-list --extended-regexp --grep after eval qr validation only

**Impact:** CPU exhaustion ReDoS degrading gitweb for all users

**Remediation:** Timeout-bound matching, pattern complexity limits, or disable regexp search by default
