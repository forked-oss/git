# Application Security Review

Automated security findings for **git**.

- **Generated:** 2026-06-23 02:59 UTC
- **Active findings:** 9

## Summary

| Severity | Count |
|----------|------:|
| high | 3 |
| medium | 6 |

## Findings

### 1. git send-email shell injection via to-cmd cc-cmd and header-cmd

- **Severity:** high
- **Status:** active
- **Location:** git-send-email.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-23T02:59:49+00:00
- **Attacker:** Local user or CI job invoking git send-email with attacker-influenced sendemail.* config or CLI options
- **Controlled input:** to-cmd cc-cmd or header-cmd strings containing shell metacharacters
- **Attack path:** execute_cmd opens pipe with unquoted command string open my $fh, -|, "$cmd \Q$file\E" invoking /bin/sh -c on attacker-controlled prefix
- **Impact:** Arbitrary command execution as the user running git send-email

### 2. git-cvsserver arbitrary file write via ../ path traversal in CVS commit

- **Severity:** high
- **Status:** active
- **Location:** git-cvsserver.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-13T19:25:43-07:00
- **Reported:** https://github.com/forked-oss/git/pull/26
- **Attacker:** CVS client authenticated to a git-cvsserver instance with commit access
- **Controlled input:** Filenames in CVS Modified and Argument requests such as ../../.ssh/authorized_keys
- **Attack path:** filecleanup does not strip ../ and req_ci rename writes attacker content to arbitrary writable paths
- **Impact:** Arbitrary file write as git-cvsserver process user including SSH key overwrite

### 3. git-send-email shell injection via sendemail.*Cmd config values

- **Severity:** high
- **Status:** active
- **Location:** git-send-email.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-22T19:32:34-07:00
- **Attacker:** Malicious repository maintainer who can commit or influence git config for sendemail.tocmd sendemail.cccmd sendemail.headercmd or sendemail.sendmailcmd
- **Controlled input:** Shell metacharacters in sendemail command config values
- **Attack path:** execute_cmd opens pipe to unquoted cmd string with only the temp file path escaped; victim running git send-email executes attacker-controlled shell
- **Impact:** Remote code execution on machines of users who run git send-email against trojaned repositories

### 4. git-cvsserver shell injection via open(pipe, "| $hook") with attacker-controlled CVSROOT path

- **Severity:** medium
- **Status:** active
- **Location:** git-cvsserver.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-13T19:25:43-07:00
- **Reported:** https://github.com/forked-oss/git/pull/26
- **Attacker:** CVS client that can specify arbitrary CVSROOT when --allow-root is not configured
- **Controlled input:** Root CVS protocol request setting GIT_DIR from attacker directory name with shell metacharacters
- **Attack path:** req_ci open pipe to hooks/post-receive invokes /bin/sh -c on attacker-controlled GIT_DIR path
- **Impact:** Remote code execution as git-cvsserver process user

### 5. Gitweb CGI::Carp fatalsToBrowser exposes stack traces to unauthenticated clients

- **Severity:** medium
- **Status:** active
- **Location:** gitweb/gitweb.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-18T19:01:42-07:00
- **Reported:** https://github.com/forked-oss/git/pull/30
- **Attacker:** Unauthenticated HTTP client that can trigger unhandled errors in gitweb
- **Controlled input:** Requests that cause Perl die or fatal errors such as malformed parameters or resource failures
- **Attack path:** use CGI::Carp fatalsToBrowser installs a global die handler that renders Perl stack traces including file paths and module internals to the HTTP response
- **Impact:** Information disclosure of server filesystem layout and internal implementation details to unauthenticated clients

### 6. Gitweb grep search passes attacker-controlled text as git grep CLI flags

- **Severity:** medium
- **Status:** active
- **Location:** gitweb/gitweb.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-01T23:18:16-07:00
- **Attacker:** Unauthenticated HTTP client with access to gitweb where search and grep are enabled
- **Controlled input:** searchtext query parameter with values starting with - such as --threads=1000
- **Attack path:** git_search_files passes searchtext as bare argv to git grep before --; git grep parse_options treats leading-dash values as flags
- **Impact:** Denial of service against gitweb worker; potential unintended search scope beyond repository tree

### 7. Gitweb ref parameters allow git CLI flag injection

- **Severity:** medium
- **Status:** active
- **Location:** gitweb/gitweb.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-16T19:01:00-07:00
- **Reported:** https://github.com/forked-oss/git/pull/28
- **Attacker:** Unauthenticated remote HTTP client against a public gitweb instance
- **Controlled input:** h, hb, hp, hpb query parameters with values beginning with - such as --all
- **Attack path:** is_valid_ref_format accepts leading dash; gitweb passes values to git rev-list and similar before -- separator so git parses them as flags
- **Impact:** Scope expansion and resource exhaustion beyond intended branch or ref scoping

### 8. Gitweb stored XSS via unescaped repository clone and remote URLs

- **Severity:** medium
- **Status:** active
- **Location:** gitweb/gitweb.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-16T19:01:00-07:00
- **Reported:** https://github.com/forked-oss/git/pull/28
- **Attacker:** Principal who can write repository metadata on the gitweb host
- **Controlled input:** cloneurl file entries, gitweb.url config values, or remote.*.url values containing HTML or javascript payloads
- **Attack path:** format_repo_url and git_remotes_list embed URLs raw in HTML without esc_html or esc_url
- **Impact:** Stored XSS enabling session theft and CSRF against gitweb administrators

### 9. Gitweb user-controlled regular expressions enable ReDoS

- **Severity:** medium
- **Status:** active
- **Location:** gitweb/gitweb.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-01T23:18:16-07:00
- **Attacker:** Unauthenticated HTTP client with search enabled
- **Controlled input:** searchtext when search_use_regexp is set
- **Attack path:** Syntax validated only with eval qr; pattern applied in Perl and passed to git grep -E and git rev-list --extended-regexp --grep
- **Impact:** CPU exhaustion ReDoS degrading or blocking gitweb for all users
