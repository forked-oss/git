# Application Security Review — git

**Scan date:** 2026-06-02 (Pacific)
**Commit:** `59ff4886a579f4bc91e976fe18590b9ae02c7a08`
**Branch:** `cursor/application-security-review-126f`

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer tracking; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] Gitweb grep search passes attacker-controlled text as git grep CLI flags

- **Location:** `gitweb/gitweb.perl`
- **Impact:** DoS against gitweb worker; potential unintended search scope

## 2. [MEDIUM] Gitweb user-controlled regular expressions enable ReDoS

- **Location:** `gitweb/gitweb.perl`
- **Impact:** CPU exhaustion ReDoS degrading gitweb for all users

## Remediation priorities

Address high-severity items first. Each finding should be verified on the scanned commit before patch design.
