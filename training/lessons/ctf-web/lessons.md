# ctf-web lessons

## ctf-web-2026-11-24-eval-blocklist-and-path-regex-bypassed-with-chr - Eval blocklist and path regex bypassed with chr
- Date: 2026-11-24
- Challenge type: Server-side Python eval with a keyword blocklist and a file-path regex
- Symptom / obstacle: The filter rejected forbidden substrings (os, cat, ls) and also rejected path syntax (dots, slashes, hex escapes, extensions), so both the obvious RCE payload and the obvious file-read payload failed.
- What failed and why: Naive payloads such as __import__('os'), open('flag.txt').read(), and open('/flag.txt').read() were rejected by the keyword check or the path regex.
- What worked: The builtin open() was not blocklisted, so no module import was needed. Build the path at runtime by concatenating split words and replacing filtered punctuation with chr() codes (chr(46) for '.', chr(47) for '/'): open('fl'+'ag'+chr(46)+'txt').read(). The request contains no forbidden substring or literal path syntax, while eval reconstructs the real path.
- Evidence / verification status: verified; executed_payload: against a local Flask app using the exact filter disclosed in the challenge HTML, the naive payloads were rejected and the chr-built path payload returned the flag
- Generalizable rule and prerequisites: When an eval filter blocks both keywords and path syntax, look for an unblocked primitive such as open(); rebuild the path with string concatenation and chr() character codes so the raw request contains no forbidden substring or punctuation.
- Confirmed helpful uses:

## ctf-web-2026-11-24-php-redirect-without-exit-leaks-the-response-body - PHP redirect without exit leaks the response body
- Date: 2026-11-24
- Challenge type: PHP access-control redirect that omits exit
- Symptom / obstacle: An unauthenticated request to a protected PHP page returned a 302 to the login page, and following the redirect showed only the public page, so the protected output was not visible in a browser.
- What failed and why: Following the Location header or checking only the status code discarded the 302 body and hid the protected content; the redirect looked like a complete access denial.
- What worked: Request the protected URL with redirect following disabled and inspect the 302 body. The script continued after header('Location: ...') and rendered the protected block in the same response. Supplying the action parameter on that no-follow request triggered the protected branch.
- Evidence / verification status: verified; observed_output: On a PHP practice level, a no-follow GET to the protected URL returned HTTP 302 with the protected credentials in the body; a follow-up request returned HTTP 200 without them.
- Generalizable rule and prerequisites: When a PHP access check calls header('Location: ...') but does not exit, the protected code still runs and its output can be sent with the 302; request protected URLs with redirects disabled and read the 302 body, including any action parameter needed to trigger the protected branch.
- Confirmed helpful uses:

## ctf-web-2026-11-24-client-controlled-header-access-gate-bypass - Client-controlled header access gate bypass
- Date: 2026-11-24
- Challenge type: Access control based on a spoofable request header
- Symptom / obstacle: The page denied access and stated that authorized users should arrive from a specific origin; the check used the Referer header.
- What failed and why: Requesting the page directly, or with unrelated header values, kept the access-denied response because the expected origin was missing.
- What worked: Set Referer to the exact origin named in the error and replay the request; the server treated the client-controlled header as proof of origin and returned the protected content.
- Evidence / verification status: verified; observed_output: A direct request was denied; adding the Referer value named in the denial returned the protected page and the next credential. The studied writeup uses the same pattern with a User-Agent gate.
- Generalizable rule and prerequisites: When an access decision depends on a client-controlled header, read the expected value from the error message or source and replay it; a plain request header is not authentication. Prerequisite: the decision is a header check, not a TLS or browser fingerprint.
- Confirmed helpful uses:
