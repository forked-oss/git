# Application Security Review — git

**Scanned commit:** `59ff4886a579f4bc91e976fe18590b9ae02c7a08`
**Review date:** 2026-06-18 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] Gitweb grep search passes attacker-controlled text as git grep CLI flags

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated HTTP client with access to gitweb where search and grep are enabled
- **Controlled input:** searchtext query parameter with values starting with - such as --threads=1000
- **Attack path:** git_search_files passes searchtext as bare argv to git grep before --; git grep parse_options treats leading-dash values as flags
- **Impact:** Denial of service against gitweb worker; potential unintended search scope beyond repository tree

## 2. [MEDIUM] Gitweb user-controlled regular expressions enable ReDoS

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated HTTP client with search enabled
- **Controlled input:** searchtext when search_use_regexp is set
- **Attack path:** Syntax validated only with eval qr; pattern applied in Perl and passed to git grep -E and git rev-list --extended-regexp --grep
- **Impact:** CPU exhaustion ReDoS degrading or blocking gitweb for all users

## 3. [HIGH] git-cvsserver arbitrary file write via ../ path traversal in CVS commit

- **Location:** `git-cvsserver.perl`
- **Attacker:** CVS client authenticated to a git-cvsserver instance with commit access
- **Controlled input:** Filenames in CVS Modified and Argument requests such as ../../.ssh/authorized_keys
- **Attack path:** filecleanup does not strip ../ and req_ci rename writes attacker content to arbitrary writable paths
- **Impact:** Arbitrary file write as git-cvsserver process user including SSH key overwrite

## 4. [MEDIUM] git-cvsserver shell injection via open(pipe, "| $hook") with attacker-controlled CVSROOT path

- **Location:** `git-cvsserver.perl`
- **Attacker:** CVS client that can specify arbitrary CVSROOT when --allow-root is not configured
- **Controlled input:** Root CVS protocol request setting GIT_DIR from attacker directory name with shell metacharacters
- **Attack path:** req_ci open pipe to hooks/post-receive invokes /bin/sh -c on attacker-controlled GIT_DIR path
- **Impact:** Remote code execution as git-cvsserver process user

## 5. [MEDIUM] Gitweb ref parameters allow git CLI flag injection

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated remote HTTP client against a public gitweb instance
- **Controlled input:** h, hb, hp, hpb query parameters with values beginning with - such as --all
- **Attack path:** is_valid_ref_format accepts leading dash; gitweb passes values to git rev-list and similar before -- separator so git parses them as flags
- **Impact:** Scope expansion and resource exhaustion beyond intended branch or ref scoping

## 6. [MEDIUM] Gitweb stored XSS via unescaped repository clone and remote URLs

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Principal who can write repository metadata on the gitweb host
- **Controlled input:** cloneurl file entries, gitweb.url config values, or remote.*.url values containing HTML or javascript payloads
- **Attack path:** format_repo_url and git_remotes_list embed URLs raw in HTML without esc_html or esc_url
- **Impact:** Stored XSS enabling session theft and CSRF against gitweb administrators

## 7. [MEDIUM] Gitweb CGI::Carp fatalsToBrowser exposes stack traces to unauthenticated clients *(new this scan)*

- **Location:** `gitweb/gitweb.perl`
- **Attacker:** Unauthenticated HTTP client that can trigger unhandled errors in gitweb
- **Controlled input:** Requests that cause Perl die or fatal errors such as malformed parameters or resource failures
- **Attack path:** use CGI::Carp qw(fatalsToBrowser) installs a global die handler that renders Perl stack traces including file paths and module internals to the HTTP response
- **Impact:** Information disclosure of server filesystem layout and internal implementation details to unauthenticated clients
