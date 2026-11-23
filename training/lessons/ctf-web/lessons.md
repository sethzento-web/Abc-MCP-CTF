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
