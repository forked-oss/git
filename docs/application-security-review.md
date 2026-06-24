# Application Security Review

Automated security findings for **git**.

- **Generated:** 2026-06-24 02:00 UTC
- **Active findings:** 10

## Summary

| Severity | Count |
|----------|------:|
| high | 3 |
| medium | 7 |

## Findings

### 1. git-cvsserver arbitrary file write via ../ path traversal in CVS commit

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

### 2. git-send-email shell injection via sendemail.*Cmd config values

- **Severity:** high
- **Status:** active
- **Location:** git-send-email.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-22T19:32:34-07:00
- **Reported:** https://github.com/forked-oss/git/pull/32
- **Attacker:** Malicious repository maintainer who can commit or influence git config for sendemail.tocmd sendemail.cccmd sendemail.headercmd or sendemail.sendmailcmd
- **Controlled input:** Shell metacharacters in sendemail command config values
- **Attack path:** execute_cmd opens pipe to unquoted cmd string with only the temp file path escaped; victim running git send-email executes attacker-controlled shell
- **Impact:** Remote code execution on machines of users who run git send-email against trojaned repositories

### 3. Shell injection via eval on client-controlled push options in pre-receive sample hook

- **Severity:** high
- **Status:** active
- **Location:** templates/hooks/pre-receive.sample
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Attacker:** Any user with push access to a repository where the administrator enabled the sample pre-receive hook
- **Controlled input:** `git push --push-option=...` values exposed as `GIT_PUSH_OPTION_N` environment variables
- **Attack path:** Hook executes `eval "value=\$GIT_PUSH_OPTION_$i"`; attacker supplies push options containing `$(command)` or backticks; eval re-parses the expanded string as shell, executing injected commands on the server during receive-pack
- **Impact:** Remote command execution as the git receive-pack process user
- **Remediation:** Replace eval with direct environment variable expansion (e.g. `${!var}`) or strict allowlist parsing of push option values

### 4. Gitweb grep search passes attacker-controlled text as git grep CLI flags

- **Severity:** medium
- **Status:** active
- **Location:** gitweb/gitweb.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-01T23:18:16-07:00
- **Attacker:** Unauthenticated HTTP client with access to gitweb where search and grep are enabled
- **Controlled input:** searchtext query parameter with values starting with - such as --threads=1000
- **Attack path:** git_search_files passes searchtext as bare argv to git grep before --; git grep parse_options treats leading-dash values as flags
- **Impact:** Denial of service against gitweb worker; potential unintended search scope beyond repository tree

### 5. Gitweb user-controlled regular expressions enable ReDoS

- **Severity:** medium
- **Status:** active
- **Location:** gitweb/gitweb.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-01T23:18:16-07:00
- **Attacker:** Unauthenticated HTTP client with search enabled
- **Controlled input:** searchtext when search_use_regexp is set
- **Attack path:** Syntax validated only with eval qr; pattern applied in Perl and passed to git grep -E and git rev-list --extended-regexp --grep
- **Impact:** CPU exhaustion ReDoS degrading or blocking gitweb for all users

### 6. git-cvsserver shell injection via open(pipe, "| $hook") with attacker-controlled CVSROOT path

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

### 9. Stored XSS via blob_plain serving attacker HTML inline with default prevent_xss disabled

- **Severity:** medium
- **Status:** active
- **Location:** gitweb/gitweb.perl
- **Commit:** 59ff4886a579f4bc91e976fe18590b9ae02c7a08
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Attacker:** User with push access to a repository mirrored on gitweb
- **Controlled input:** Blob content and filename (e.g. `.html` or `.svg`) committed to the repository
- **Attack path:** `$prevent_xss` defaults to `0`; `blob_plain` serves raw blob bytes with native MIME type and `Content-Disposition: inline` without sanitization; victim opens the raw blob URL in gitweb origin
- **Impact:** Stored XSS against gitweb viewers (session theft, UI defacement, chained actions in the gitweb domain)
- **Remediation:** Enable `$prevent_xss = 1` by default or force `Content-Disposition: attachment` for non-safe MIME types

### 10. Gitweb CGI::Carp fatalsToBrowser exposes stack traces to unauthenticated clients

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
