# Application Security Review — git

**Scanned commit:** `59ff4886a579f4bc91e976fe18590b9ae02c7a08`
**Review date:** 2026-06-14 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] Gitweb grep search passes attacker-controlled text as git grep CLI flags

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated HTTP client with access to gitweb where search and grep are enabled
- **Controlled input:** `searchtext` query parameter with values starting with `-` such as `--threads=1000`
- **Attack path:** `git_search_files` passes `searchtext` as bare argv to `git grep` before `--`; `git grep` `parse_options` treats leading-dash values as flags
- **Impact:** Denial of service against gitweb worker; potential unintended search scope beyond repository tree

## 2. [MEDIUM] Gitweb user-controlled regular expressions enable ReDoS

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated HTTP client with search enabled
- **Controlled input:** `searchtext` when `search_use_regexp` is set
- **Attack path:** Syntax validated only with `eval qr`; pattern applied in Perl and passed to `git grep -E` and `git rev-list --extended-regexp --grep`
- **Impact:** CPU exhaustion ReDoS degrading or blocking gitweb for all users

## 3. [HIGH] git-cvsserver arbitrary file write via ../ path traversal in CVS commit

- **Location:** `git-cvsserver.perl`
- **Attacker:** CVS client authenticated to a git-cvsserver instance with commit access
- **Controlled input:** Filenames in CVS `Modified` and `Argument` requests such as `../../.ssh/authorized_keys`
- **Attack path:** `filecleanup` strips leading `/` and `./` but not `../`; `req_ci` renames uploaded temp files to the unsanitized path relative to the worktree temp directory
- **Impact:** Arbitrary file write as the git-cvsserver process user, including SSH key overwrite for repository takeover

## 4. [MEDIUM] git-cvsserver shell injection via open(pipe, "| $hook") with attacker-controlled CVSROOT path

- **Location:** `git-cvsserver.perl`
- **Attacker:** CVS client that can specify an arbitrary CVSROOT path when `--allow-root` is not configured
- **Controlled input:** `Root` CVS protocol request setting `$ENV{GIT_DIR}`
- **Attack path:** After commit, `req_ci` runs `hooks/post-receive` with Perl two-argument `open("| $hook")`, invoking `/bin/sh -c` on a path derived from attacker-controlled `GIT_DIR` containing shell metacharacters
- **Impact:** Remote code execution as the git-cvsserver process user
