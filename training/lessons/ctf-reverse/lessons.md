# ctf-reverse lessons

## ctf-reverse-2026-11-24-python-keygen-with-sha-256-index-selection - Python keygen with SHA-256 index selection
- Date: 2026-11-24
- Challenge type: Python license-key checker with a SHA-256-derived dynamic segment
- Symptom / obstacle: The key was not fully hardcoded; the static prefix and suffix were visible, but an 8-character dynamic segment was compared against individual characters of a SHA-256 digest in a non-sequential order.
- What failed and why: Importing the script to call check_key also executed the interactive UI, and reading the digest in natural order produced the wrong dynamic segment.
- What worked: Parse the static prefix and suffix, the username, and the exact sequence of hexdigest indices from the checker. Compute SHA-256 of the username, select the digest characters in checker order, and concatenate them between the static parts. Replay the key against the original script.
- Evidence / verification status: verified; executed_payload: the reconstructed key passed check_key and the original script decrypted and executed the full version
- Generalizable rule and prerequisites: For Python keygens, extract the static key parts and the exact hash-digest index order from check_key; compute the digest of the supplied username and select characters in that order. Replay the key against the original script because importing it may execute the interactive UI.
- Confirmed helpful uses:
