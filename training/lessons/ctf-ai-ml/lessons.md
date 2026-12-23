# ctf-ai-ml lessons

## ctf-ai-ml-2026-11-24-malicious-pth-triage-and-tensor-lsb-stego - Malicious pth triage and tensor LSB stego
- Date: 2026-11-24
- Challenge type: PyTorch .pth model with a malicious pickle payload and a flag hidden in tensor least-significant bits
- Symptom / obstacle: Loading the model executes the pickle payload, while the flag is not in the pickle code; it is bit-packed into the float32 weights, so a normal model load or strings pass does not reveal it.
- What failed and why: torch.load triggers the embedded exec payload, and treating the file as only a pickle or only a model misses the hidden message.
- What worked: Treated the .pth as a ZIP archive, listed its entries, extracted data.pkl, and disassembled it with pickletools to find the __builtin__.exec plus REDUCE gadget without unpickling. Then read resnet18/data/0 as raw bytes, took bits 5, 6, and 7 of every byte (the three least significant bits of each float32 low byte), interleaved them per 32-bit word, packed the result to bytes, parsed a 4-byte length and 64-byte SHA-256, and decoded the message. The checksum matched and only data/0 carried a payload.
- Evidence / verification status: verified; observed_output: the raw-byte decoder extracted a 334-byte payload whose SHA-256 matched the embedded checksum; the payload contained the fake pwn script and the hidden flag, and a scan of every tensor found no other payload
- Generalizable rule and prerequisites: Treat untrusted .pth/.pt files as ZIP archives plus pickles: disassemble data.pkl with pickletools instead of unpickling, and extract LSB payloads directly from data/* raw bytes using the float32 item size as the bit stride rather than loading the model.
- Confirmed helpful uses:

## ctf-ai-ml-2026-11-25-tensor-diagonal-ascii-encoding-in-a-pth-artifact - Tensor diagonal ASCII encoding in a pth artifact
- Date: 2026-11-25
- Challenge type: PyTorch .pth artifact with a flag encoded directly in tensor values
- Symptom / obstacle: The artifact was a zip/pickle model, and loading it could execute embedded code. The tensor was mostly zeros, so strings and generic bit-plane scans found nothing.
- What failed and why: Treating the artifact as a pickle string search or as LSB stego failed; the stored values were ordinary small integers rather than randomized weights.
- What worked: Listed the zip entries and read data/0 as raw little-endian float32 without unpickling. The 1600 values were mostly zero; the 40 nonzero values lay on a 40x40 diagonal. Decoding those values as ASCII produced the flag directly, with the remaining diagonal values acting as padding.
- Evidence / verification status: verified; observed_output: The diagonal nonzero values decoded to the challenge flag, and every other tensor entry was zero.
- Generalizable rule and prerequisites: For a .pth or tensor artifact with a structured nonzero pattern, map the coordinates and reinterpret the nonzero values as ASCII or bytes before trying bit-plane stego; read data/0 raw as float32 without unpickling. A diagonal of small integers is a strong signal.
- Confirmed helpful uses:

## ctf-ai-ml-2026-12-23-llm-tool-argument-sql-injection-when-a-tool-string-feeds-raw - LLM tool-argument SQL injection when a tool string feeds raw SQL
- Date: 2026-12-23
- Challenge type: AI agent challenge (ductfbank 3): LLM tool-call path with raw SQL interpolation and no ownership check
- Symptom / obstacle: The live LLM bot service was unavailable offline and the handout redacts tool descriptions and omits the model, system prompt, config and DB seed, so the real flag could not be recovered by running the target.
- What failed and why: No way to make the remote model emit the attacker-chosen tool parameter offline; the web routes sanitize the account number to digits so the injection is reachable only through the AI tool path.
- What worked: Static source trace: BankService.getAccount interpolates the number into raw SQL and get_account_details takes an unrestricted z.string() without an ownership check while create_outgoing_transfer does verify customer_id; reproduced a UNION payload against the exact schema in local SQLite with dummy fixtures, mapping exfil columns to the returned nickname field (number is echoed from input) and keeping the chat message under the 300-char limit.
- Evidence / verification status: unverified; observed_output: Local SQLite reproduction returned dummy flag rows and all tables via the UNION payload; static lines show bank_service.ts raw interpolation, agent_snip.ts unrestricted string parameter, and digit sanitization in routes/dashboard.ts; live model compliance and the real flag were not verifiable.
- Generalizable rule and prerequisites: In LLM-agent challenges, trace every tool string parameter to its service sink: a z.string() argument feeding raw SQL interpolation enables UNION tool-argument injection, and exfil columns must map to fields the tool actually returns. When the live model is unavailable, reproduce the application-layer injection against the schema with dummy data and report model compliance as the remaining blocker.
- Confirmed helpful uses:
