# Application Security Review Findings

Repository: [git](https://github.com/forked-oss/git)

Total active findings: 13

## Gitweb grep search passes attacker-controlled text as git grep CLI flags

**Severity:** medium

**Location:** gitweb/gitweb.perl

**Attacker:** Unauthenticated HTTP client with access to gitweb where search and grep are enabled

**Controlled input:** searchtext query parameter with values starting with - such as --threads=1000

**Attack path:** git_search_files passes searchtext as bare argv to git grep before --; git grep parse_options treats leading-dash values as flags

**Impact:** Denial of service against gitweb worker; potential unintended search scope beyond repository tree

## Gitweb user-controlled regular expressions enable ReDoS

**Severity:** medium

**Location:** gitweb/gitweb.perl

**Attacker:** Unauthenticated HTTP client with search enabled

**Controlled input:** searchtext when search_use_regexp is set

**Attack path:** Syntax validated only with eval qr; pattern applied in Perl and passed to git grep -E and git rev-list --extended-regexp --grep

**Impact:** CPU exhaustion ReDoS degrading or blocking gitweb for all users

## git-cvsserver arbitrary file write via ../ path traversal in CVS commit

**Severity:** high

**Location:** git-cvsserver.perl

**Attacker:** CVS client authenticated to a git-cvsserver instance with commit access

**Controlled input:** Filenames in CVS Modified and Argument requests such as ../../.ssh/authorized_keys

**Attack path:** filecleanup does not strip ../ and req_ci rename writes attacker content to arbitrary writable paths

**Impact:** Arbitrary file write as git-cvsserver process user including SSH key overwrite

## git-cvsserver shell injection via open(pipe, "| $hook") with attacker-controlled CVSROOT path

**Severity:** medium

**Location:** git-cvsserver.perl

**Attacker:** CVS client that can specify arbitrary CVSROOT when --allow-root is not configured

**Controlled input:** Root CVS protocol request setting GIT_DIR from attacker directory name with shell metacharacters

**Attack path:** req_ci open pipe to hooks/post-receive invokes /bin/sh -c on attacker-controlled GIT_DIR path

**Impact:** Remote code execution as git-cvsserver process user

## Gitweb ref parameters allow git CLI flag injection

**Severity:** medium

**Location:** gitweb/gitweb.perl

**Attacker:** Unauthenticated remote HTTP client against a public gitweb instance

**Controlled input:** h, hb, hp, hpb query parameters with values beginning with - such as --all

**Attack path:** is_valid_ref_format accepts leading dash; gitweb passes values to git rev-list and similar before -- separator so git parses them as flags

**Impact:** Scope expansion and resource exhaustion beyond intended branch or ref scoping

## Gitweb stored XSS via unescaped repository clone and remote URLs

**Severity:** medium

**Location:** gitweb/gitweb.perl

**Attacker:** Principal who can write repository metadata on the gitweb host

**Controlled input:** cloneurl file entries, gitweb.url config values, or remote.*.url values containing HTML or javascript payloads

**Attack path:** format_repo_url and git_remotes_list embed URLs raw in HTML without esc_html or esc_url

**Impact:** Stored XSS enabling session theft and CSRF against gitweb administrators

## Gitweb CGI::Carp fatalsToBrowser exposes stack traces to unauthenticated clients

**Severity:** medium

**Location:** gitweb/gitweb.perl

**Attacker:** Unauthenticated HTTP client that can trigger unhandled errors in gitweb

**Controlled input:** Requests that cause Perl die or fatal errors such as malformed parameters or resource failures

**Attack path:** use CGI::Carp fatalsToBrowser installs a global die handler that renders Perl stack traces including file paths and module internals to the HTTP response

**Impact:** Information disclosure of server filesystem layout and internal implementation details to unauthenticated clients

## git-send-email shell injection via sendemail.*Cmd config values

**Severity:** high

**Location:** git-send-email.perl

**Attacker:** Malicious repository maintainer who can commit or influence git config for sendemail.tocmd sendemail.cccmd sendemail.headercmd or sendemail.sendmailcmd

**Controlled input:** Shell metacharacters in sendemail command config values

**Attack path:** execute_cmd opens pipe to unquoted cmd string with only the temp file path escaped; victim running git send-email executes attacker-controlled shell

**Impact:** Remote code execution on machines of users who run git send-email against trojaned repositories

## Shell injection via eval on client-controlled push options in pre-receive sample hook

**Severity:** high

**Location:** templates/hooks/pre-receive.sample

**Attacker:** User with push access when administrator enabled the sample pre-receive hook

**Controlled input:** git push --push-option values containing shell metacharacters exposed as GIT_PUSH_OPTION_N

**Attack path:** eval value=\$GIT_PUSH_OPTION_i re-parses expanded push option string executing injected commands during receive-pack

**Impact:** Remote command execution as git receive-pack process user

## Stored XSS via blob_plain serving attacker HTML inline with default prevent_xss disabled

**Severity:** medium

**Location:** gitweb/gitweb.perl

**Attacker:** User with push access to a repository mirrored on gitweb

**Controlled input:** HTML or SVG blob content committed to the repository

**Attack path:** prevent_xss defaults to 0; blob_plain serves raw bytes inline with native MIME type without sanitization

**Impact:** Stored XSS against gitweb viewers enabling session theft and CSRF

## git-cvsserver Root path traversal bypasses repository allowlist

**Severity:** high

**Location:** git-cvsserver.perl

**Attacker:** CVS client authenticated to git-cvsserver with --allow-root or strict-paths allowlist configured

**Controlled input:** Root CVS protocol request with parent-directory segments such as /allowed-repo/../../../other-repo

**Attack path:** req_Root concatenates base-path with attacker Root without normalizing ..; GIT_DIR is set to the traversal path and strict-paths allowlist regex matches the prefix before traversal segments resolve on disk

**Impact:** Access to Git repositories outside the configured allowlist enabling read and write of unauthorized repository data

## Gitweb stored XSS via unescaped README.html on project summary page

**Severity:** medium

**Location:** gitweb/gitweb.perl

**Attacker:** Repository maintainer or anyone with filesystem write access under projectroot for a mirrored repository

**Controlled input:** HTML or JavaScript content in README.html placed beside the bare repository on disk

**Attack path:** git_summary calls insert_file on projectroot/project/README.html when prevent_xss defaults to 0; insert_file streams raw bytes into the HTML body without esc_html

**Impact:** Stored XSS against gitweb viewers enabling session theft and CSRF when victims open the project summary page

## Malicious bundle-uri enables client-side SSRF and local file read

**Severity:** high

**Location:** bundle-uri.c

**Attacker:** Malicious git remote operator or anyone controlling fetch.bundleuri or clone --bundle-uri

**Controlled input:** Bundle manifest URIs using http:// https:// or file:// schemes

**Attack path:** copy_uri_to_file fetches HTTP(S) via git-remote-https or copies file:// paths with copy_file without host allowlist during fetch_bundle_uri

**Impact:** SSRF to internal networks and cloud metadata plus arbitrary local file read as the git process user
