# ctf-web lessons

## ctf-web-2026-11-24-eval-blocklist-and-path-regex-bypassed-with-chr - Eval blocklist and path regex bypassed with chr
- Evidence / verification status: verified; executed_payload: against a local Flask app using the exact filter disclosed in the challenge HTML, the naive payloads were rejected and the chr-built path payload returned the flag
- Promoted to: [Python eval path-rebuilding variant](../../../ctf-web/server-side-exec.md#server-side-js-eval-blocklist-bypass)

## ctf-web-2026-11-24-php-redirect-without-exit-leaks-the-response-body - PHP redirect without exit leaks the response body
- Evidence / verification status: verified; observed_output: On a PHP practice level, a no-follow GET to the protected URL returned HTTP 302 with the protected credentials in the body; a follow-up request returned HTTP 200 without them.
- Promoted to: [PHP redirect-body variant](../../../ctf-web/auth-and-access.md#public-admin-login-route-cookie-seeding-ehax-2026)

## ctf-web-2026-11-24-client-controlled-header-access-gate-bypass - Client-controlled header access gate bypass
- Evidence / verification status: verified; observed_output: A direct request was denied; adding the Referer value named in the denial returned the protected page and the next credential. The studied writeup uses the same pattern with a User-Agent gate.
- Promoted to: [Client-controlled header-gate variant](../../../ctf-web/auth-and-access.md#host-header-bypass)
- Confirmed helpful uses:
  - 2026-12-23 | DUCTF 2025 web sodium (hard): RPC allowlist gate behind Pound reverse proxy | observed_output: The RPC 403 response named the allowlisted loopback value, so replaying X-Forwarded-For with that loopback value changed 403 Access denied into an accepted stats request in the local lab

## ctf-web-2026-11-24-php-session-file-newline-injection - PHP session file newline injection
- Evidence / verification status: verified; observed_output: After the newline injection, the next request with the same session ID reported an admin session and returned the next credential; the initial request reported a regular user.
- Promoted to: [PHP session-handler newline variant](../../../ctf-web/auth-and-access.md#colonnewline-injection-in-string-separator-serialization-evlz-ctf-2019)

## ctf-web-2026-11-25-ssti-blocklist-bypass-by-smuggling-attribute-names-in-query - SSTI blocklist bypass by smuggling attribute names in query args
- Evidence / verification status: verified; observed_output: The forged fetch request returned the local marker read from the flag file; direct template payloads returned the blocklist or parser error instead.
- Promoted to: [SSTI attribute-name parameter variant](../../../ctf-web/server-side.md#ssti-quote-filter-bypass-via-__dict__update-apoorvctf-2026)

## ctf-web-2026-11-25-openstamanager-custom-update-zip-installs-php-into-webroot - OpenSTAManager custom update ZIP installs PHP into webroot
- Evidence / verification status: verified; executed_payload: A custom ZIP with a MODULE ini and a PHP shell returned the module-install redirect, and the uploaded PHP then ran id as the web service account.
- Promoted to: [OpenSTAManager custom-update variant](../../../ctf-web/server-side-exec.md#zipslip--sqli)

## ctf-web-2026-11-25-olivetin-password-argument-shell-injection-through-the-conne - OliveTin password argument shell injection through the Connect JSON API
- Evidence / verification status: verified; executed_payload: The action returned a log entry and its injected command ran id as uid 0, creating root-owned proof files.
- Promoted to: [OliveTin Connect API password-argument injection](../../../ctf-web/server-side-exec.md#olivetin-connect-api-password-argument-injection)

## ctf-web-2026-11-25-mass-assignment-sets-is-admin-through-a-settings-update - Mass assignment sets is_admin through a settings update
- Evidence / verification status: verified; observed_output: The admin auth endpoint returned false before the PUT and true after it, and the same session then passed the admin-only route check.
- Promoted to: [REST settings pointer under WebSocket Mass Assignment](../../../ctf-web/server-side-exec.md#websocket-mass-assignment)

## ctf-web-2026-11-25-blind-api-command-injection-exfiltrated-through-base64-url-c - Blind API command injection exfiltrated through base64 URL callbacks
- Evidence / verification status: verified; executed_payload: Callbacks arrived from the target for several metacharacters, and the base64 URL leak returned command output such as id and directory listings.
- Promoted to: [Blind API callback variant](../../../ctf-web/server-side-2.md#command-injection)

## ctf-web-2026-11-25-replaying-an-hmac-signed-game-api-with-rotating-checkpoint-t - Replaying an HMAC-signed game API with rotating checkpoint tokens
- Evidence / verification status: verified; executed_payload: The replayed session returned the staff-tier flag, distinct from the player-tier decoy.
- Promoted to: [Signed checkpoint flows with rotating tokens](../../../ctf-web/auth-and-access.md#signed-checkpoint-flows-with-rotating-tokens)

## ctf-web-2026-11-25-devtools-conditional-breakpoint-source-injection - DevTools conditional breakpoint source injection
- Evidence / verification status: verified; observed_output: In Chromium 142 via Playwright/CDP, after anti(debug) the patched page's global leak held 49 characters whose SHA-256 matched the challenge metadata flag exactly, and window.success was true; a second run that used string accumulation instead of console.log reproduced the same match.
- Promoted to: [DevTools conditional breakpoint source injection](../../../ctf-web/client-side-advanced.md#devtools-conditional-breakpoint-source-injection)

## ctf-web-2026-11-25-unicode-filler-and-asi-change-javascript-assignment-targets - Unicode filler and ASI change JavaScript assignment targets
- Evidence / verification status: verified; observed_output: The decoded 49-character pool was a permutation of the recovered password and passed the unlock character-class check; applying only ROT47 produced a non-matching multiset.
- Promoted to: [Unicode filler and ASI variant](../../../ctf-web/client-side.md#jsfuck-decoding)

## ctf-web-2026-11-25-python-object-graph-copy-pollutes-flask-secret-key - Python object graph copy pollutes Flask SECRET_KEY
- Evidence / verification status: verified; observed_output: In the challenge's Flask app, the POST changed app.config['SECRET_KEY'] to the chosen value (checked in-process), and a cookie forged with that value received HTTP 200 from /play instead of the unauthenticated redirect.
- Promoted to: [Writable-object-graph copy variant](../../../ctf-web/server-side.md#python-strformat-attribute-traversal-plaidctf-2017)
- Confirmed helpful uses:
  - 2026-12-23 | DUCTF 2025 web sodium (hard): second-order str.format injection leaking the RPC FLAG env value | observed_output: Injecting x={config.__init__.__globals__[FLAG]} into the RPC debug log and requesting /stats?get_log=1 returned HTTP 200 with the FLAG placeholder substituted in the body

## ctf-web-2026-11-25-perl-glob-assignment-hijacks-universal-can-for-file-read - Perl glob assignment hijacks UNIVERSAL can for file read
- Evidence / verification status: verified; observed_output: A local Perl harness using the challenge's copyItems/setAttribute/item_delegate code redefined UNIVERSAL::can, and can('hasAllItems') returned the item_delegate result with the contents of a local proof file; the full Flask /play path stored that content in the response session.
- Promoted to: [Perl symbol-table file-read variant](../../../ctf-web/server-side-exec.md#perl-open-rce)

## ctf-web-2026-12-01-extension-classified-pickle-loaders-bypass-restricted-unpick - Extension-classified pickle loaders bypass restricted unpicklers
- Evidence / verification status: verified; executed_payload: an uploaded weights-extension pickle ran an HTTP callback from the validation worker and the upload response exposed the command's return type, proving execution in the loader context
- Promoted to: [Extension-routing pickle-loader variant](../../../ctf-web/server-side-deser.md#python-pickle-deserialization)

## ctf-web-2026-12-01-no-shell-command-runner-still-yields-shell-via-sh-c - No-shell command runner still yields shell via sh -c
- Evidence / verification status: verified; executed_payload: sh -c id>/tmp/idtest produced a root id in the exfiltrated file while a command substitution was sent literally; the base64 pipeline executed the container enumeration and the listener received the output
- Promoted to: [No-shell command-runner variant](../../../ctf-web/server-side-2.md#command-injection)

## ctf-web-2026-12-01-predictable-password-reset-token-from-server-time - Predictable password reset token from server time
- Date: 2026-12-01
- Challenge type: Flask app with a SHA1 password-reset token built from server time and username
- Symptom / obstacle: The reset token depended on the server's current time to hundredths of a second and on the username; the documented parameter name was stale, and the valid account name was not obvious.
- What failed and why: Deriving tokens from the tester's local clock and timezone and testing only jane, admin, and clarice produced invalid tokens; the source's TEMPORARY parameter returned Invalid parameter on the live app.
- What worked: Enumerated usernames from the leaked source and included administrator; triggered the forgot-password request and immediately read the server's displayed time from the index page; built tokens as SHA1(server_time_without_milliseconds + '.' + two-digit hundredths + ' . ' + USERNAME.upper()) for all 100 hundredths; discovered the live parameter name token by parameter fuzzing or Arjun; one token for administrator returned the reset page, allowing a password reset and login.
- Evidence / verification status: unverified; none: Source: user-provided writeup; the writeup reports a valid reset token for the administrator account, but this was not reproduced in the current session.
- Generalizable rule and prerequisites: When a reset token is a hash of the server timestamp and the username, use the server's own displayed time rather than the tester's clock, try every hundredth of a second, enumerate usernames from the source including administrator, and discover the live parameter name instead of trusting the documented one. Prerequisites: the token hash recipe is known and the server exposes its current time.
- Confirmed helpful uses:

## ctf-web-2026-12-01-concurrent-brute-force-wedges-flask-dev-server-with-global-d - Concurrent brute force wedges Flask dev server with global DB connection
- Date: 2026-12-01
- Challenge type: Flask development server with one global pymysql connection tested by parallel login requests
- Symptom / obstacle: The login form returned normal invalid-credential pages at first, so parallel credential testing looked safe; the app later stopped answering on every route, including the root page.
- What failed and why: Running 40 to 80 concurrent ffuf workers against the login route produced a large request backlog and left the Flask/Werkzeug app unresponsive; a single request to the root and administrator routes also timed out afterward. The leaked source uses one module-level pymysql.connect shared by all requests.
- What worked: The intended password-reset logic flaw avoids the login DB brute force entirely. For a wedged app, recognize that the shared DB connection is likely desynchronized and plan for an app or container restart; do not keep sending requests or start another brute-force run.
- Evidence / verification status: unverified; none: observed during this task. After parallel login scans, the root and administrator routes timed out; the leaked source shows one global pymysql connection. The exact desynchronization cause is inferred rather than proven.
- Generalizable rule and prerequisites: Avoid high-concurrency credential brute force against a Flask/Werkzeug development server that shares one global database connection; it can wedge the connection and take every route down. Prefer the application's logic-flaw path, and if the app hangs after concurrent requests, suspect the shared connection and expect to need a restart. Prerequisites: source or behavior indicates a single global DB handle and a naive single-threaded server.
- Confirmed helpful uses:
  - 2026-12-03 | MySQL stacked-statement probe against the same Flask app model with a shared connection | observed_output: A stacked CALL command left every route unresponsive until the machine was reset; the app process was single-threaded and the database handle was shared.

## ctf-web-2026-12-02-lockout-captcha-chain-solved-to-resume-credential-brute-forc - Lockout captcha chain solved to resume credential brute force
- Evidence / verification status: verified; observed_output: The automated client completed repeated three-captcha chains and reset the lockout, then found a working pair from the provided wordlists; the authenticated login response returned the challenge flag. No credentials, target address, or flag value are stored here.
- Promoted to: [Bounded CAPTCHA-chain variant](../../../ctf-web/auth-and-access.md#login-form-brute-force)

## ctf-web-2026-12-02-php-mail-loads-ld-preload-when-sendmail-is-missing - PHP mail loads LD_PRELOAD when sendmail is missing
- Evidence / verification status: verified; executed_payload: The constructor ran through mail()/LD_PRELOAD and sudo -n produced uid 0; the root script read the host disk with debugfs and returned the host user flag. No credentials, target address, or flag value are stored here.
- Promoted to: [Missing-sendmail LD_PRELOAD variant](../../../ctf-web/server-side-exec-2.md#php7-opcache-binary-webshell--ld_preload-disable_functions-bypass-alictf-2016)

## ctf-web-2026-12-02-acts-as-hashids-default-salt-is-the-model-name - Acts-as-hashids default salt is the model name
- Evidence / verification status: verified; observed_output: The recomputed hashid matched the live public URL exactly, and the recomputed target hashid returned the record containing the password.
- Promoted to: [acts_as_hashids encoded-ID variant](../../../ctf-web/auth-and-access.md#idor-on-unauthenticated-wip-endpoints-srdnlenctf-2026)

## ctf-web-2026-12-02-guzzle-fw1-gadget-json-escapes-a-php-webshell-payload - Guzzle FW1 gadget JSON-escapes a PHP webshell payload
- Date: 2026-12-02
- Challenge type: PHP deserialization file-write gadget used as a webshell upload
- Symptom / obstacle: The file-write gadget persisted a cookie jar as JSON, and the first webshell contained double quotes.
- What failed and why: The written file existed but returned HTTP 500 because JSON escaping turned the double quotes inside the PHP block into backslash-escaped sequences, producing a parse error.
- What worked: Used a quote-free webshell such as `<?php system($_GET[1]); ?>`; the gadget's JSON wrapper is output as text, but the PHP engine still executes the code between the `<?php` and `?>` tags, so the command ran.
- Evidence / verification status: verified; executed_payload: The quote-free shell returned the web service account's uid and the command output; the double-quote version returned HTTP 500.
- Generalizable rule and prerequisites: For a file-write gadget that stores payloads as JSON, keep the embedded PHP free of double quotes and backslashes; PHP executes code inside `<?php ... ?>` even when it sits inside a JSON string, and the JSON escaping otherwise corrupts the code.
- Confirmed helpful uses:

## ctf-web-2026-12-03-tier-hpp-and-hls-ingest-job-leak-a-host-console - Tier HPP and HLS ingest job leak a host console
- Date: 2026-12-03
- Challenge type: Multi-stage web lab with a Django social app, a Flask HLS camera API, and a Docker host. Outside help: a user-supplied writeup described the intended chain; each step was reproduced on the live target.
- Symptom / obstacle: A low-privilege guard token could list an admin-only camera, but the stream request downgraded an admin tier supplied only in the JSON body to guard, so the admin manifest and the keypad code stayed hidden. The SCADA terminal also rejected the first flag and its common encodings.
- What failed and why: Changing only the JSON body tier to admin returned effective_tier guard. Encoding the first flag as hex, base64, or a hash did not satisfy the SCADA terminal. A 4-digit SCADA token brute force and broad credential guessing were unproductive and generated enough load to make the lab services intermittently unreachable; stop high-concurrency guessing when the target starts timing out.
- What worked: Send the privileged tier in both the query string and the JSON body to /v1/streams/request (camera_id=cam-admin and tier=admin in the query plus the same fields in the body). The API returned effective_tier admin. The admin HLS manifest exposed #EXT-X-SESSION-DATA endpoints /v1/ingest/diagnostics and /v1/ingest/jobs plus an rtsp_url. A POST to /v1/ingest/diagnostics created a job; GET /v1/ingest/jobs/<JOB> returned the console port and a token; sending that token to the console yielded a shell as a video-operations service account whose home held the second flag half. A world-readable helper then opened a shell as a second user in the docker group; sg docker -c 'docker exec <CONTAINER> ...' exposed the SCADA source and unlock code. Submitting the unlock code to the exit-check endpoint returned the third flag, and the final escape check accepted all three flags.
- Evidence / verification status: verified; accepted_submission: The HPP request returned effective_tier admin; the admin manifest contained the ingest session data; the ingest job returned a console token and the service shell returned the second flag half; the docker helper and exec produced the SCADA unlock code; the exit check returned the third flag; /cgi-bin/escape_check.sh returned ok:true for all three flags.
- Generalizable rule and prerequisites: When a JSON API derives an authorization tier from the body, test HTTP parameter pollution with the tier and camera in both the query string and the body; privileged HLS manifests can expose internal ingest job endpoints whose job token opens a host console. Prerequisites: a valid low-privilege token and a tier comparison that merges query parameters.
- Confirmed helpful uses:

## ctf-web-2026-12-03-uuidd-randomizes-the-werkzeug-debugger-pin-node - uuidd randomizes the Werkzeug debugger PIN node
- Date: 2026-12-03
- Challenge type: Flask/Werkzeug debugger PIN on Ubuntu 20.04
- Symptom / obstacle: The standard machine-id and NIC-MAC PIN derivation failed on the live image.
- What failed and why: PINs derived from the interface MAC with machine-id, cgroup-suffix, and boot-id variants all failed pinauth. The app stdout and stderr are an unlinked root-owned cron tmpfile, so the printed PIN was not readable. Stacked MySQL statements wedged the single-threaded Flask app.
- What worked: Recognized uuidd socket activation from process start timing: uuidd started 0.2 to 0.4 seconds after the app child on each reset, and its unit hardens the network with PrivateNetwork and AF_UNIX restrictions. That explains a random uuid node when get_node_id fails and getrandom supplies the multicast node. Used user-authorized public writeups to confirm the room's intended chain and static answers instead of continuing to guess PINs.
- Evidence / verification status: unverified; observed_output: On three resets the MAC-based PIN and machine-id/cgroup/boot-id variants returned auth false, while uuidd started shortly after the app child. No direct read of the uuidd node; the random-node cause is inferred.
- Generalizable rule and prerequisites: Before deriving a Werkzeug debugger PIN from the NIC MAC, check for socket-activated uuidd and its PrivateNetwork and AddressFamily hardening. If uuidd starts right after the app and MAC-based PIN variants fail, the node may be random and the PIN non-derivable; prefer reading the PIN from the server console or log, disabling uuidd, or setting WERKZEUG_DEBUG_PIN for a controlled restart. Prerequisites: Flask debug mode, libuuid/uuid-runtime on the host, and access to process start times or unit files.
- Confirmed helpful uses:

## ctf-web-2026-12-05-hidden-diff-section-via-rfc934-and-x-indented-headers - Hidden diff section via RFC934 and X-indented headers
- Date: 2026-12-05
- Challenge type: CI documentation-patch policy bot with a GNU patch 2.7.6 apply step
- Symptom / obstacle: The policy bot parsed unified diffs itself and rejected any file section outside docs, stray +++ or --- headers, and hunk headers without a file section. The real apply step used GNU patch, so a plain hidden Makefile section was rejected by the bot.
- What failed and why: A plain second ---/+++ header section for Makefile was rejected (R5/R7). Prefixing the whole section with RFC934 '- ' made the bot treat the headers as commentary, but a bare +++ and @@ still tripped R5/R8. Prefixing every line with '- ' also failed because GNU patch applies RFC934 encapsulation only to lines beginning with '-'.
- What worked: Keep the bot-visible docs hunk normal, then hide a second file section: write the old header as '- --- a/<file>', the new header as 'X+++ b/<file>', the hunk header as 'X@@ ... @@', and indent every hunk body line by one space. GNU patch treats X as indentation, strips it, and applies the section; the bot treats the X-prefixed headers as commentary and the indented body as commentary, while the '- ---' line is not a header to it. The apply log showed both docs and the hidden file patched, and make executed a marker added to the hidden Makefile section.
- Evidence / verification status: verified; executed_payload: Against the live CI, the bot accepted a patch listing only docs/install.md, the apply log showed patching file Makefile, and make executed the marker added in the hidden section; the same construct was reproduced locally with GNU patch 2.7.6.
- Generalizable rule and prerequisites: When a policy validator and the real tool use different diff parsers, test a hidden file section that the validator sees as commentary but GNU patch still applies: RFC934 '- ' encapsulation for the old header plus X-prefixed new and hunk headers and one-space-indented hunk lines. Prerequisites: a GNU patch apply step, a validator that only recognizes column-0 headers, and one valid in-policy file section to satisfy at least one change.
- Confirmed helpful uses:

## ctf-web-2026-12-05-scoped-cache-key-timing-oracle-and-quota-eviction-poisoning - Scoped cache key timing oracle and quota eviction poisoning
- Date: 2026-12-05
- Challenge type: Scheduled release lane using a shared HTTP build cache with scoped tokens, immutable keys, prefix restore, and LRU quota
- Symptom / obstacle: The release-only secret was used only in a scheduled sign job. Its toolchain came from a cache entry whose key was a truncated hash of a root-only lock file. The community token could not restore the release-scope entry, direct prefix guesses did not affect the release lane, and the exact key was masked in logs.
- What failed and why: Saving guessed toolchain prefixes in community scope did not make the release lane use them. Forcing a cache miss only made the release runner copy the trusted toolchain and try to save it under the same key. The exact key stayed masked.
- What worked: Time GET /v1/restore?prefix=<guess> with the community token. A prefix matching the scope-hidden release entry produced a 130-180 ms slow 404, while non-matching prefixes took about 0.7-1.1 ms because the cache loaded and verified the matching entry before the scope check. Testing each next hex character recovered the full 12-hex key. Save incompressible community entries until the shared 12 MiB quota evicted the release entry, then immediately save a malicious gzip tar under the freed exact key with the community token. The next scheduled release logged a 0.00 MiB hit and extracted the community tar; the sign step executed the attacker-controlled signer with the release secret in its environment. Printing the secret as hex and base64 bypassed exact-value log masking.
- Evidence / verification status: verified; executed_payload: Timing medians separated matching and non-matching prefixes by two orders of magnitude; the release lane logged hit (0.00 MiB) for the attacker tar; the injected signer printed the hex/base64-encoded release secret in the public log.
- Generalizable rule and prerequisites: For a scope-isolated cache with prefix restore, recover a hidden entry key by timing prefix guesses (a matching prefix is slower because the entry is loaded before the scope check); then evict the immutable entry with quota-filling saves and store a malicious payload under the freed exact key before the victim restore. Prerequisites: prefix lookup, LRU quota eviction, and a restore path that accepts the community entry after the key is freed.
- Confirmed helpful uses:

## ctf-web-2026-12-05-postgresql-channel-name-truncation-and-keeper-band-collision - PostgreSQL channel-name truncation and keeper band collision
- Date: 2026-12-05
- Challenge type: Flask/PostgreSQL SSE app with private notification channels and a TESLA-style key-chain vault
- Symptom / obstacle: Private streams required owner or admin. The keeper handoff band was hidden and its name was reserved. Channels were built as <workspace uuid>:<stream name>, PostgreSQL truncates LISTEN/NOTIFY names at 63 bytes, stream names were limited to 24 JavaScript string units, and the vault required live interval keys for three consecutive intervals.
- What failed and why: Direct tuning to private streams returned 403. Exact keeper band names were rejected as reserved. Invite-only workspace joins, mass assignment, SQL and path tricks, key-seed derivations, and forcing server errors did not produce the live key. The per-user stream limit blocked large candidate sets until old test streams were deleted.
- What worked: A private rotation stream with a long name was eavesdropped by creating a public stream whose channel shared the first 63 bytes; the rotation events exposed a vault path, delayed-disclosure keys, and a keeper handoff band name. The handoff band name was reserved, but appending a single UTF-16 unit was allowed. Creating public streams named <band><single unit> in the same workspace made PostgreSQL truncate both channels to the same 63 bytes, so the listeners received the live handoff event at each interval start. Submitting the live key to the vault API for three consecutive intervals advanced the turns and the final response contained the vault contents.
- Evidence / verification status: verified; executed_payload: The live server returned turns 1, 2, and 3 for three consecutive interval keys, and the third turn returned opened true with the vault contents.
- Generalizable rule and prerequisites: In PostgreSQL LISTEN/NOTIFY apps, channel identifiers truncate to 63 bytes: a public stream whose channel shares that prefix with a private band receives its events, and a reserved band name can be collided by appending a single UTF-16 unit. Collect per-interval live keys from the band at interval boundaries and submit them in three consecutive intervals. Prerequisites: app channels are <workspace uuid>:<stream name>, the name-length budget allows one extra unit, and candidate streams can be created in the same workspace.
- Confirmed helpful uses:

## ctf-web-2026-12-07-no-op-button-hides-a-non-enumerable-console-decoder - No-op button hides a non-enumerable console decoder
- Date: 2026-12-07
- Challenge type: Client-side JavaScript puzzle with a decoy button and a hidden window function
- Symptom / obstacle: Clicking the page button only logged random status strings. The real flag decoder was a non-enumerable window property whose name was assembled from character-code arrays, so it was not visible as a normal global in suggestions.
- What failed and why: Following the button's mouseenter and click listeners produced only noise; the visible UI never calls the decoder.
- What worked: Read the full inline script. XORed the two equal-length character-code arrays to recover the candidate string, and noted that the repeated XOR mask helper is an involution, so applying it twice is identity. Confirmed the candidate against the script's own checksum (sum of charCode * (index+1) mod 9973), then called the hidden window function from a headless browser console; it passed the check and printed the decoded result.
- Evidence / verification status: verified; observed_output: In a live headless Chromium session, invoking the recovered non-enumerable window function printed the decoded flag after the page's integrity check passed; offline decoding produced the same value, while the click handler emitted only junk strings.
- Generalizable rule and prerequisites: When a button is a deliberate no-op, inspect the inline script for non-enumerable window functions whose names are built from character codes; recover the name and call it from the console. Decode character-code arrays by applying the XOR masks, remembering that the same mask applied twice cancels, and confirm the candidate with any embedded checksum instead of trusting comments. Prerequisites: inline client-side JavaScript and a console-capable browser.
- Confirmed helpful uses:

## ctf-web-2026-12-20-client-supplied-lua-save-logic-executed-server-side - Client-supplied Lua save logic executed server-side
- Date: 2026-12-20
- Challenge type: Web save-import API that evaluates client-supplied Lua score logic from an upload
- Symptom / obstacle: The save import endpoint accepted only an undocumented binary FSSV format and rejected raw JSON and plain numeric bodies with malformed or bad-magic errors.
- What failed and why: Guessing JSON fields and plain score text did not pass the parser; the chunk layout and which chunk carried executable logic were unknown until the downloadable official client was inspected.
- What worked: The client showed the format: FSSV magic, a u16 version, then [tag:u8][len:u32][payload] chunks, with a trailing tag 5 after which the rest of the file is Lua save logic; the server loads and runs that text with a save table, and the exposed globals included os, io, and debug, so os.execute ran callbacks and a chosen score was returned.
- Evidence / verification status: verified; executed_payload: the Lua os.execute payload ran curl callbacks to the listener, io.popen returned shell output, and a chosen numeric score appeared in the validated_score JSON response.
- Generalizable rule and prerequisites: When a save or score import service evaluates official-client validation logic, recover the binary format from the client and test any client-supplied logic field as a code sink; check the Lua globals for os, io, and debug before assuming a sandbox.
- Confirmed helpful uses:

## ctf-web-2026-12-20-second-order-ssti-through-shared-database-display-name - Second-order SSTI through shared database display name
- Date: 2026-12-20
- Challenge type: Internal Flask leaderboard rendering a database display_name through render_template_string
- Symptom / obstacle: An internal leaderboard API read display_name and score columns from a shared MySQL database that the save service database account could write, and the leaderboard service ran as a different account holding the user flag.
- What failed and why: Attempts to set display_name through the save service API (player_name in the Lua result and in profile state) left the stored value as Anonymous; the cause was not determined, so the write was performed directly with the save service database grants.
- What worked: Updating the leaderboard display_name to a Jinja expression and requesting the internal top endpoint rendered it: 7*7 became 49, and a cycler.__init__.__globals__.os.popen payload executed as the leaderboard account and read its 640 root-owned flag file.
- Evidence / verification status: verified; executed_payload: the top endpoint response line contained the rendered expression output, and the os.popen payload returned the target account flag file content.
- Generalizable rule and prerequisites: When two services share a database and one renders stored text as a template, treat columns writable by the other service account as second-order SSTI sinks and trigger the rendering endpoint after writing.
- Confirmed helpful uses:

## ctf-web-2026-12-23-unicode-normalized-url-scheme-bypass-plus-header-gated-forma - Unicode-normalized URL scheme bypass plus header-gated format leak
- Date: 2026-12-23
- Challenge type: Web: SSRF scheme-blacklist bypass, proxy header trust gate, second-order str.format injection
- Symptom / obstacle: A Flask URL fetcher blocked file/gopher/dict schemes; an internal h11 RPC service behind a Host-routed proxy allowed only loopback clients, required a shared key stored in the app .env, and its /stats template formatted a debug log.
- What failed and why: Plain file:// URLs were blocked; the RPC 403 named the expected auth header and specified the allowlisted loopback value; no direct endpoint echoed the env FLAG.
- What worked: Prefixed file:// with U+00A0 so urlparse/urlsplit saw an empty scheme while urlopen's unwrap().strip() restored file:// (leaking the shared key from the app .env); a single client-supplied X-Forwarded-For loopback value does not survive real Pound 4.15 (it appends the client address), but a decoy first header plus a second X-Forwarded-For loopback header does (h11 keeps the last duplicate; see ctf-web-2026-12-24-pound-duplicate-x-forwarded-for-bypass-for-loopback-allowlist); sent the key as auth-key, injected x={config.__init__.__globals__[FLAG]} as a query parameter that /stats logs, then requested /stats?get_log=1 so str.format(config=config) substituted the FLAG value into the 200 response.
- Evidence / verification status: verified; observed_output: Local lab: plain file:// leaked no key while the U+00A0 variant returned it; wrong auth-key or wrong X-Forwarded-For gave 403; the get_log request returned HTTP 200 with the substituted FLAG placeholder in the body. (Corrected 2026-12-24: that 200 came from a mock-Pound lab; on the real Docker stack a single-header X-Forwarded-For is appended by Pound and fails; see ctf-web-2026-12-24-pound-duplicate-x-forwarded-for-bypass-for-loopback-allowlist. No outside help used.)
- Generalizable rule and prerequisites: When a blocklist checks urlparse(url).scheme and a later urlopen(url) strips/unwraps the string, try Unicode whitespace prefixes that the parsing libraries treat differently (NBSP before file://). Combine a leaked shared key with the proxy's forwarding-header behavior (real Pound 4.15 appends the client address to the first X-Forwarded-For; duplicate headers can bypass last-wins parsers) to pass an internal allowlist, and look for log-then-format sinks for second-order template injection.
- Confirmed helpful uses:

## ctf-web-2026-12-24-pound-duplicate-x-forwarded-for-bypass-for-loopback-allowlis - Pound duplicate X-Forwarded-For bypass for loopback allowlist
- Date: 2026-12-24
- Challenge type: Web: real Pound 4.15 reverse proxy in front of an h11 RPC allowlist, SSRF and second-order str.format leak
- Symptom / obstacle: The RPC allowlist required the stripped x-forwarded-for header to equal the loopback string exactly, but real Pound appends the client address to a supplied header, so a single spoofed header never matches (the earlier mock-Pound lab assumed it would).
- What failed and why: A single X-Forwarded-For loopback header became loopback plus the container gateway address and was denied; sending Connection: close made the h11 server log its MUST_CLOSE state braces into debug.log, breaking the later str.format.
- What worked: With the shared key leaked from the Flask app .env by SSRF, send a decoy first X-Forwarded-For header and a second X-Forwarded-For loopback header: real Pound 4.15 appends the client address only to the first header, and the h11 handler's header dict keeps the last duplicate (loopback) so the allowlist passes. Add the auth-key header, log the format payload through a /stats query parameter, then fetch /stats?get_log=1 so template.format(config=config) substitutes the FLAG value into the HTTP 200 body; omit Connection: close.
- Evidence / verification status: verified; observed_output: Real Docker stack: one spoofed header gave 403 with the appended address, the decoy plus second header reached the auth check (Invalid Auth-Key), and with the correct key the full chain returned HTTP 200 containing the FLAG placeholder. Contradicts the 2026-12-23 mock-Pound single-header lesson (ctf-web-2026-12-23-unicode-normalized-url-scheme-bypass-plus-header-gated-forma), whose claim is wrong under real Pound.
- Generalizable rule and prerequisites: With a reverse proxy in front, verify how the proxy rewrites forwarding headers before trusting a spoof; a duplicate-header trick (decoy first, exact value second) beats last-wins header parsers when the proxy edits only the first occurrence. When a later str.format reads a log, also avoid client-controlled connection headers that make the server log brace-bearing state.
- Confirmed helpful uses:

## ctf-web-2026-12-24-prototype-signed-param-bypass-plus-yaml-polyglot-overwrite-i - Prototype-signed param bypass plus YAML polyglot overwrite in a Bun app
- Date: 2026-12-24
- Challenge type: Web: JSON-to-YAML microservice with HMAC-signed fields on Bun 1.1.16
- Symptom / obstacle: A Hono app only accepted payloads whose signed.* fields carried a valid HMAC, a blacklist blocked traversal-ish strings, and the flag file was mode 400 under another user (a setuid getflag helper existed).
- What failed and why: Direct traversal in outputPrefix was blocked by the blacklist, wrong signatures were rejected with 400, and the signed field set was otherwise fixed to the known example payloads.
- What worked: Sent signed.__proto__ = {outputPrefix: ...}: getSignedData copies via for...in then Object.entries(signedData) sees only own properties, so the valid signature still matches while signedData.outputPrefix resolves through the prototype. outputPrefix '../../proc/self/fd/3 + NUL' passes the blacklist; Bun 1.1.16 truncates Bun.write paths at the NUL byte so the forced -hex.yaml suffix disappears and the live entrypoint (fd 3) is overwritten. The YAML string begins with 'a: /*' and ends with a folded scalar holding '*/ code', forming a YAML/TypeScript polyglot. A second request with outputPrefix pointing at a nonexistent dir makes the un-awaited Bun.write reject (ENOENT); Bun exits, start.sh restarts, the polyglot runs code that spawns /bin/getflag and serves its output on port 1337.
- Evidence / verification status: verified; observed_output: Controls: wrong signature 400; proto payload with a valid example signature returned 200 and wrote a yaml; the overwrite request returned 200; after restart the HTTP poll returned the local placeholder flag; docker logs showed unhandled ENOENT, exit, and bun restart; reproduced twice from a clean container, while cat flag.txt as the app user was permission denied. No outside help used.
- Generalizable rule and prerequisites: When a service HMACs Object.entries of an object populated with for...in, try a __proto__ key so inherited fields escape the signature scope. Combine with runtime quirks (Bun 1.1.16 truncates Bun.write paths at NUL) to defeat suffix/prefix enforcement. Turn a YAML stringify sink into a polyglot (a: /* ... */ code) and use a crash-restart loop to execute it.
- Confirmed helpful uses:

## ctf-web-2026-12-24-nginx-request-uri-rewrite-traversal-and-pdo-nul-identifier-i - nginx request_uri rewrite traversal and PDO NUL identifier injection
- Date: 2026-12-24
- Challenge type: Web: PHP 8.4 + nginx + MariaDB animal app with HMAC-signed JSON API
- Symptom / obstacle: The app signed API requests with HMAC, nginx blocked .php URIs and normalized ordinary traversal, and the flag file name was randomized at build; source disclosure was needed to learn the app secret and the API shape.
- What failed and why: Ordinary ../ and %2f traversal was normalized by nginx, direct PHP requests were blocked by a \.php(?:$|/) rule, and the signed endpoints refused requests without the HMAC key.
- What worked: Triggered the nginx rewrite `^ /index.php$request_uri last` with an absolute-form empty-path target (`GET http://host?/static/../config.php%20`): the rewritten URI starts /index.php? and escapes the php regex, so the unanchored static try_files regex traversed and returned config.php source with APP_SECRET_KEY. With that key, signed /index.php/api/animal/<double-encoded-name>/fields/<double-encoded-fields>; the extra nginx URI decode turned %2500 into a NUL, and PDO emulated-prepare placeholder confusion (NUL inside a backtick identifier plus a trailing #) let a bound value inject and return imagedir glob:///flag-* (leaking the randomized flag name). Repeated the traversal to read /flag-<random>.txt.
- Evidence / verification status: verified; observed_output: Stage 1 returned HTTP 200 config.php source with APP_SECRET_KEY; stage 2 returned HTTP 200 with imagedir glob:///flag-*/flag-<hex>.txt; stage 3 returned HTTP 200 with the local placeholder flag; the exploit script contains no hardcoded flag, filename or secret. No outside help used.
- Generalizable rule and prerequisites: nginx `rewrite ... $request_uri last` can be abused with an absolute-form empty-path target (GET http://host?/static/../file) so the rewritten URI begins /index.php?; unanchored static location regexes then allow .. traversal and source disclosure. With a leaked HMAC key, chain a double-encoding nginx decode into PDO emulated-prepare NUL-in-identifier + comment injection to alter bound values or return glob:// paths, then read the named file.
- Confirmed helpful uses:

## ctf-web-2026-12-24-error-page-msg-double-decode-in-document-write-and-trailing - Error page msg double decode in document.write and trailing-dot frame launcher
- Date: 2026-12-24
- Challenge type: Web error page with a reflected message parameter, a top-level host suffix redirect, and an admin link-inspector bot holding a session cookie
- Symptom / obstacle: The 404 page reflected the message parameter into a single-quoted JS string after escaping quotes and angle brackets as \uXXXX, and a head script redirected top-level visitors away when location.host ended with the lab suffix, so the body XSS never ran; the trailing-dot FQDN failed the suffix check but is a different cookie host.
- What failed and why: Raw HTML payloads appeared as \uXXXX escapes in the page source; top-level canonical visits navigated to the off-site landing page before any body script or injected element executed; trailing-dot host XSS ran but document.cookie had no session cookie because cookies do not match the trailing-dot host; alternate HTTPS ports stalled and HTTP alternate ports redirected to 443.
- What worked: Treat the escape as part of the exploit: the JS engine turns the \uXXXX escapes back into angle brackets and quotes when the string value is concatenated into document.write, so the message parameter carrying a script tag executed as DOM XSS. Host the payload on the trailing-dot FQDN (endsWith fails so no redirect) and have its script frame the canonical host with the same message payload; inside the frame window != window.top skips the redirect, the XSS runs under the canonical origin, and document.cookie exposed the bot's session cookie, exfiltrated with an Image request to a webhook.
- Evidence / verification status: verified; observed_output: Local headless Chromium reproduced the document.write XSS and the nested-frame callback; two report-bot submissions produced callbacks from the bot whose framed canonical page supplied a non-empty document.cookie (value redacted) while the trailing-dot page's own document.cookie was empty. No outside writeup or search was used.
- Generalizable rule and prerequisites: When a reflected value is escaped only for a JS string context (\uXXXX) and then reused in an HTML sink such as document.write, the escapes decode at runtime and yield live HTML; when a head script redirects only top-level windows whose location.host endsWith a suffix, a trailing-dot FQDN defeats the suffix check and can frame the canonical host so window != window.top, letting the XSS run with the canonical origin's cookie scope. Prerequisites: the reflected parameter reaches the JS string and later an HTML sink; the guard checks window==window.top and a host suffix; the browser exposes the framed origin's cookies.
- Confirmed helpful uses:

## ctf-web-2026-12-24-cached-profile-leak-via-popup-priming-login-csrf-and-stored - Cached profile leak via popup priming login CSRF and stored XSS
- Date: 2026-12-24
- Challenge type: Web app with a per-user profile page cached as private max-age, a stored firstname XSS, a CSRF-able login endpoint and a link-opening admin bot
- Symptom / obstacle: The admin bot opened reported links in a fresh browser context with an admin session cookie (SameSite=Lax), so state could not persist across visits; the admin's API key was rendered only on the admin's own /profile, cross-site POSTs could not use the admin cookie, and X-Frame-Options denied iframes.
- What failed and why: Two-visit cache priming failed because the bot used a fresh context per report (cookies, localStorage and the HTTP cache did not persist, and a report submitted while the bot was busy was dropped). A cross-site form POST to /profile with an XSS firstname was not authenticated because the admin cookie was SameSite=Lax. In local Chromium 156 the window.open-primed profile was not returned by an only-if-cached fetch, and an over-narrow API-key regex missed the admin's differently formatted key.
- What worked: One visit: the attacker page opened the target /profile in a popup so the admin profile was cached, submitted a cross-site POST to /login with the attacker's credentials (no existing cookie needed; the response replaced the session), then navigated the popup to /profile?x=1 (cache-busted) where the stored firstname XSS ran; the XSS fetched /profile, received the cached admin profile, extracted the text of the api-key element and exfiltrated it with an Image request. Submitting that key to the logged-in verify endpoint returned the flag.
- Evidence / verification status: verified; observed_output: On the live bot the exfil callback contained the admin API key read from the cached profile page's api-key element (page title matched the profile page, and the first regex returned NOMATCH only because the admin key uses a different format); posting the recovered key to the verify endpoint returned the flag (redacted). Local headless Chromium 156 did not reproduce the popup-primed cache hit, so that step was browser-dependent. No outside writeup or search was used.
- Generalizable rule and prerequisites: When a bot holds a SameSite=Lax session on an app whose per-user page is cached (private, max-age) and login accepts a cross-site POST, you can read the victim's cached page in one visit: prime the victim page in a popup, log the browser into your account with the login POST (no existing cookie needed), then load your stored-XSS page under a cache-busting query and fetch the original URL so the fetch is served from the victim's cache. Extract the secret by element id or selector instead of assuming a key format. Prerequisites: the login POST replaces the session, the victim page is cacheable and popups are allowed.
- Confirmed helpful uses:

## ctf-web-2026-12-24-self-xss-restored-from-disk-cache-with-history-traversal - Self-XSS restored from disk cache with history traversal
- Date: 2026-12-24
- Challenge type: Web app with a stored self-XSS that only fires in the attacker's own session, a cross-site login CSRF, and a per-user page cached with private max-age
- Symptom / obstacle: The stored self-XSS ran only in the attacker's own session, while the victim's data existed only in the victim's page; after a login CSRF the session changed and the earlier page seemed gone, and X-Frame-Options: DENY blocked iframes.
- What failed and why: Per the writeup, logging the victim into the attacker account and navigating to the XSS endpoint fired the payload but without the victim's data, and framing was denied by X-Frame-Options. (Not reproduced in this session.)
- What worked: Open the victim's page in a named popup, submit the login-CSRF form targeting it, navigate the popup to the XSS URL with a distinct query so the stored payload runs, and branch that payload on location.search: one branch calls history.go(-2) to walk back to the pre-swap entry, which the browser restores from the disk cache; the other branch runs in the parent after it navigates to the same XSS URL, obtains the popup handle via window.open('', name) because both windows are now same-origin, reads the secret element from the popup DOM and exfiltrates by navigating to a listener. Distinct query strings keep separate cache entries because the cache key includes the query.
- Evidence / verification status: unverified; none: Source is a user-provided writeup; the author reports history.go(-2) restoring the victim page from the disk cache and reading it from the popup DOM, and that Cache-Control: no-store alone prevents the attack; this was not reproduced in the current session.
- Generalizable rule and prerequisites: When a self-XSS only fires in your own session and login accepts a cross-site POST, the victim's previously rendered page can still be recovered from the browser disk cache: prime it in a named popup, login-CSRF the popup, run the stored XSS via a different query-string URL, then history.go(-2) back to the cached entry and read it from a same-origin window handle; keep the chain within max-age and remember the cache key includes the query. Prerequisites: the page is cacheable (no-store blocks it), login CSRF replaces the session, popups are allowed, and the pages share an origin after the swap.
- Confirmed helpful uses:

## ctf-web-2026-12-24-blob-xss-via-data-url-in-download-api-leaks-redirect-url-tok - Blob XSS via data URL in download_api leaks redirect URL token
- Date: 2026-12-24
- Challenge type: Web app with a client-side download page and an admin link-review bot
- Symptom / obstacle: The data export endpoint /api/userdata required a per-user X-Download-Token header; the admin export containing the flag was not readable with the member session or member token, and no direct access-control bypass was obvious. The /download page fetched a user-controlled download_api URL, wrapped the body in a Blob using the response Content-Type, created an object URL, and opened it in a new tab.
- What failed and why: In the first local headless Chromium test the blob page opened and its inline script ran, but relative fetch('/export') failed with a URL parse error because relative paths do not resolve against a blob: document base. Using absolute URLs fixed it; no popup-blocking or CSP obstacle appeared in the replica or on the live report bot.
- What worked: Submitted a /report link to <TARGET>/download passing an url-encoded data:text/html;base64 script as download_api (with an arbitrary token query value). The page fetched the data URL successfully despite the custom header; its response Content-Type text/html became the Blob type, and clicking the generated blob link opened a same-origin blob tab that executed the script with the admin cookies. The script fetched <TARGET>/export, followed the redirect, read the admin download token from the final fetch response.url, called /api/userdata with the X-Download-Token header, and sent the JSON to an external callback with a no-cors GET.
- Evidence / verification status: verified; observed_output: The report was accepted by /report; the external callback received the admin download token and then the admin export JSON from the admin browser; a direct /api/userdata request with that token returned HTTP 200 with the admin export containing the flag (redacted). A local Chromium replica reproduced the data-URL fetch, same-origin blob script execution, and token read from response.url.
- Generalizable rule and prerequisites: When a download helper fetches a caller-controlled URL into a Blob using the response Content-Type and opens the object URL in a new tab, pass a data:text/html URL (base64-encoded to avoid filters) to obtain same-origin script execution in the blob tab. In that script use absolute URLs because relative fetches fail to resolve in a blob document, and read fetch(...).url after a same-origin redirect to capture token query parameters hidden from redirect:manual. Prerequisites: no URL scheme allowlist, HTML MIME type preserved, blob tab allowed, and the privileged session cookie sent to same-origin fetches.
- Confirmed helpful uses:
