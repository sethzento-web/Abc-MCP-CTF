# CTF Reverse - Patterns & Techniques

## Table of Contents
- [Custom VM Reversing](#custom-vm-reversing)
  - [Analysis Steps](#analysis-steps)
  - [Common VM Patterns](#common-vm-patterns)
  - [RVA-Based Opcode Dispatching](#rva-based-opcode-dispatching)
  - [State Machine VMs (90K+ states)](#state-machine-vms-90k-states)
  - [Custom VM Reverse Engineering via Fuzzing and Instruction Set Discovery (hxp CTF 2017)](#custom-vm-reverse-engineering-via-fuzzing-and-instruction-set-discovery-hxp-ctf-2017)
- [Anti-Debugging Techniques](#anti-debugging-techniques)
  - [Common Checks](#common-checks)
  - [Bypass Technique](#bypass-technique)
  - [LD_PRELOAD Hook](#ld_preload-hook)
  - [pwntools Binary Patching (Crypto-Cat)](#pwntools-binary-patching-crypto-cat)
- [Nanomites](#nanomites)
  - [Linux (Signal-Based)](#linux-signal-based)
  - [Windows (Debug Events)](#windows-debug-events)
  - [Analysis](#analysis)
- [Self-Modifying Code](#self-modifying-code)
  - [Pattern: XOR Decryption](#pattern-xor-decryption)
- [Known-Plaintext XOR (Flag Prefix)](#known-plaintext-xor-flag-prefix)
  - [Variant: XOR with Position Index](#variant-xor-with-position-index)
- [Mixed-Mode (x86-64 / x86) Stagers](#mixed-mode-x86-64--x86-stagers)
- [LLVM (Low Level Virtual Machine) Obfuscation (Control Flow Flattening)](#llvm-low-level-virtual-machine-obfuscation-control-flow-flattening)
  - [Pattern](#pattern)
  - [De-obfuscation](#de-obfuscation)
- [S-Box / Keystream Generation](#s-box--keystream-generation)
  - [Fisher-Yates Shuffle (Xorshift32)](#fisher-yates-shuffle-xorshift32)
  - [Xorshift64* Keystream](#xorshift64-keystream)
  - [Identifying Patterns](#identifying-patterns)
- [SECCOMP/BPF Filter Analysis](#seccompbpf-filter-analysis)
  - [BPF Analysis](#bpf-analysis)
- [Exception Handler Obfuscation](#exception-handler-obfuscation)
  - [RtlInstallFunctionTableCallback](#rtlinstallfunctiontablecallback)
  - [Vectored Exception Handlers (VEH)](#vectored-exception-handlers-veh)
- [Memory Dump Analysis](#memory-dump-analysis)
  - [When Binary Dumps Memory](#when-binary-dumps-memory)
  - [Known Plaintext Attack](#known-plaintext-attack)
- [Byte-Wise Uniform Transforms](#byte-wise-uniform-transforms)
- [x86-64 Gotchas](#x86-64-gotchas)
  - [Sign Extension](#sign-extension)
  - [Loop Boundary State Updates](#loop-boundary-state-updates)
- [Custom Mangle Function Reversing](#custom-mangle-function-reversing)
- [Position-Based Transformation Reversing](#position-based-transformation-reversing)
- [Hex-Encoded String Comparison](#hex-encoded-string-comparison)
- [Signal-Based Binary Exploration](#signal-based-binary-exploration)

For malware patching, multi-stage shellcode loaders, timing/signal oracles, and CTF-specific runtime attacks (INT3 coredump oracle, signal handler chain, printf format string VM, quadtree image format), see [patterns-runtime.md](patterns-runtime.md).

---

## Custom VM Reversing

### Analysis Steps
1. Identify VM structure: registers, memory, instruction pointer
2. Reverse `executeIns`/`runvm` function for opcode meanings
3. Write a disassembler to parse bytecode
4. Decompile disassembly to understand algorithm

### Common VM Patterns
```c
switch (opcode) {
    case 1: *R[op1] *= op2; break;      // MUL
    case 2: *R[op1] -= op2; break;      // SUB
    case 3: *R[op1] = ~*R[op1]; break;  // NOT
    case 4: *R[op1] ^= mem[op2]; break; // XOR
    case 5: *R[op1] = *R[op2]; break;   // MOV
    case 7: if (R0) IP += op1; break;   // JNZ
    case 8: putc(R0); break;            // PRINT
    case 10: R0 = getc(); break;        // INPUT
}
```

### RVA-Based Opcode Dispatching
- Opcodes are RVAs pointing to handler functions
- Handler performs operation, reads next RVA, jumps
- Map all handlers by following RVA chain

### State Machine VMs (90K+ states)
```java
// BFS for valid path
var agenda = new ArrayDeque<State>();
agenda.add(new State(0, ""));
while (!agenda.isEmpty()) {
    var current = agenda.remove();
    if (current.path.length() == TARGET_LENGTH) {
        println(current.path);
        continue;
    }
    for (var transition : machine.get(current.state).entrySet()) {
        agenda.add(new State(transition.getValue(),
                            current.path + (char)transition.getKey()));
    }
}
```

**Key insight:** Custom VMs appear when the challenge bundles a bytecode blob alongside a dispatcher loop. Reverse the opcode switch table first, then write a disassembler to lift the bytecode before attempting to understand the algorithm.

### Custom VM Reverse Engineering via Fuzzing and Instruction Set Discovery (hxp CTF 2017)

Methodical black-box approach to reversing unknown VM bytecode when static analysis of the dispatch loop is too complex:

**Step 1: Determine instruction alignment.**
Dump the bytecode as bit strings at various widths (6-11 bits) to identify instruction alignment. Look for repeating patterns that suggest opcode boundaries.

**Step 2: Fuzz with random bytes.**
Send single instructions and observe effects on registers/memory to map opcodes. Reduce to minimal programs: find the shortest input that produces each observable effect.

**Step 3: Build the instruction set.**
Example discovered ISA (variable-length 6-11 bit):
```text
000 xxxxxxxx  jmpz    001 xxxxxxxx  jmp     010 xxxxxxxx  call
011 xxxxxxxx  label   1000 xxxxxxx  loadram  1001 xxxxxxx  saveram
110 xxxxxxxx  loadi   11100 xxxxxx  shl      11101 xxxxxx  shr
111100 not    111101 and    111110 or    111111 setif
```

**Step 4: Build assembler/disassembler.**
Write tools to assemble and disassemble the discovered ISA, then disassemble the challenge bytecode to understand its algorithm.

**Step 5: Implement missing primitives.**
If the ISA lacks expected operations, synthesize them from available instructions. Example: implementing XTEA decryption using only AND/OR/NOT (no native XOR or ADD):
```python
# XOR from AND/OR/NOT:  XOR(a, b) = (a OR b) AND NOT(a AND b)
# ADD via full-adder chains using AND/OR/NOT for carry propagation
def xor_from_primitives(a, b):
    return (a | b) & ~(a & b)

def add_from_primitives(a, b, bits=32):
    carry = 0
    result = 0
    for i in range(bits):
        ai = (a >> i) & 1
        bi = (b >> i) & 1
        sum_bit = xor_from_primitives(xor_from_primitives(ai, bi), carry)
        carry = (ai & bi) | (carry & xor_from_primitives(ai, bi))
        result |= (sum_bit << i)
    return result
```

**Key insight:** When static analysis of a VM's dispatch loop is too complex, black-box fuzzing can map the ISA faster. Send single instructions and observe state changes. Variable-length instruction sets require testing multiple bit widths. Once the ISA is known, complex algorithms (XTEA) can be implemented even with minimal primitives (AND/OR/NOT).

**References:** hxp CTF 2017

---

## Anti-Debugging Techniques

### Common Checks
- `IsDebuggerPresent()` (Windows)
- `ptrace(PTRACE_TRACEME)` (Linux)
- `/proc/self/status` TracerPid
- Timing checks (`rdtsc`, `time()`)
- Registry checks (Windows)

### Bypass Technique
1. Identify `test` instructions after debug checks
2. Set breakpoint at the `test`
3. Modify register to bypass conditional

```bash
# In radare2
db 0x401234          # Break at test
dc                   # Run
dr eax=0             # Clear flag
dc                   # Continue
```

### LD_PRELOAD Hook
```c
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/ptrace.h>

long int ptrace(enum __ptrace_request req, ...) {
    long int (*orig)(enum __ptrace_request, pid_t, void*, void*);
    orig = dlsym(RTLD_NEXT, "ptrace");
    // Log or modify behavior
    return orig(req, pid, addr, data);
}
```

Compile: `gcc -shared -fPIC -ldl hook.c -o hook.so`
Run: `LD_PRELOAD=./hook.so ./binary`

**Key insight:** Anti-debugging checks are the first obstacle in most reversing challenges. Look for `ptrace`, `IsDebuggerPresent`, or timing checks early in `main()` and patch or hook them before attempting deeper analysis.

### pwntools Binary Patching (Crypto-Cat)
Patch out anti-debug calls directly using pwntools — replaces function with `ret` instruction:
```python
from pwn import *

elf = ELF('./challenge', checksec=False)
elf.asm(elf.symbols.ptrace, 'ret')   # Replace ptrace() with immediate return
elf.save('patched')                   # Save patched binary
```

Other common patches:
```python
elf.asm(addr, 'nop')                  # NOP out an instruction
elf.asm(addr, 'xor eax, eax; ret')    # Return 0 (bypass checks)
elf.asm(addr, 'mov eax, 1; ret')      # Return 1 (force success)
```

---

## Nanomites

### Linux (Signal-Based)
- `SIGTRAP` (`int 3`) → Custom operation
- `SIGILL` (`ud2`) → Custom operation
- `SIGFPE` (`idiv 0`) → Custom operation
- `SIGSEGV` (null deref) → Custom operation

### Windows (Debug Events)
- `EXCEPTION_DEBUG_EVENT` → Main handler
- Parent modifies child via `PTRACE_POKETEXT`
- Magic markers: `0x1337BABE`, `0xDEADC0DE`

### Analysis
1. Check for `fork()` + `ptrace(PTRACE_TRACEME)`
2. Find `WaitForDebugEvent` loop
3. Map EAX values to operations
4. Log operations to reconstruct algorithm

**Key insight:** Nanomites hide the real computation inside signal/exception handlers that only fire under a debugger parent. If the binary forks and the child calls `ptrace(TRACEME)`, the parent is the real CPU -- log its POKE operations to reconstruct the algorithm.

---

## Self-Modifying Code

### Pattern: XOR Decryption
```asm
lea     rax, next_block
mov     dl, [rcx]        ; Input char
xor_loop:
    xor     [rax+rbx], dl
    inc     rbx
    cmp     rbx, BLOCK_SIZE
    jnz     xor_loop
jmp     rax              ; Execute decrypted
```

**Solution:** Known opcode at block start reveals XOR key (flag char).

**Key insight:** Self-modifying code decrypts the next block using each input character as a key. A known-good opcode at the start of each decrypted block (e.g., function prologue) reveals the correct key byte, recovering the flag one character at a time.

---

## Known-Plaintext XOR (Flag Prefix)

**Pattern:** Encrypted bytes given; flag format known (e.g., `0xL4ugh{`).

**Approach:**
1. Assume repeating XOR key.
2. Use known prefix (and any hint phrase) to recover key bytes.
3. Try small key lengths and validate printable output.

```python
enc = bytes.fromhex("...")  # ciphertext
known = b"0xL4ugh{say_yes_to_me"
for klen in range(2, 33):
    key = bytearray(klen)
    ok = True
    for i, b in enumerate(known):
        if i >= len(enc):
            break
        ki = i % klen
        v = enc[i] ^ b
        if key[ki] != 0 and key[ki] != v:
            ok = False
            break
        key[ki] = v
    if not ok:
        continue
    pt = bytes(enc[i] ^ key[i % klen] for i in range(len(enc)))
    if all(32 <= c < 127 for c in pt):
        print(klen, key, pt)
```

**Note:** Challenge hints often appear verbatim in the flag body (e.g., "say_yes_to_me").

### Variant: XOR with Position Index
**Pattern:** `cipher[i] = plain[i] ^ key[i % k] ^ i` (or `^ (i & 0xff)`).

**Symptoms:**
- Repeating-key XOR almost fits known prefix but breaks at later positions
- XOR with known prefix yields a "key" that changes by +1 per index

**Fix:** Remove index first, then recover key with known prefix.
```python
enc = bytes.fromhex("...")
known = b"0xL4ugh{say_yes_to_me"
for klen in range(2, 33):
    key = bytearray(klen)
    ok = True
    for i, b in enumerate(known):
        if i >= len(enc):
            break
        ki = i % klen
        v = (enc[i] ^ i) ^ b  # strip index XOR
        if key[ki] != 0 and key[ki] != v:
            ok = False
            break
        key[ki] = v
    if not ok:
        continue
    pt = bytes((enc[i] ^ i) ^ key[i % klen] for i in range(len(enc)))
    if all(32 <= c < 127 for c in pt):
        print(klen, key, pt)
```

---

## Mixed-Mode (x86-64 / x86) Stagers

**Pattern:** 64-bit ELF jumps into a 32-bit blob via far return (`retf`/`retfq`), often after anti-debug.

**Identification:**
- Bytes `0xCB` (retf) or `0xCA` (retf imm16), sometimes preceded by `0x48` (retfq)
- 32-bit disasm shows SSE ops (`psubb`, `pxor`, `paddb`) in a tight loop
- Computed jumps into the 32-bit region

**Gotchas:**
- `retf` pops **6 bytes**: 4-byte EIP + 2-byte CS (not 8)
- 32-bit blob may rely on inherited **XMM state** and **EFLAGS**
- Missing XMM/flags transfer when switching emulators yields wrong output

**Bypass/Emulation Tips:**
1. Create a UC_MODE_32 emulator, copy memory + GPRs, **EFLAGS**, and **XMM regs**
2. Run 32-bit block, then copy memory + regs back to 64-bit
3. If anti-debug uses `fork/ptrace` + patching, emulate parent to log POKEs and apply them in child

---

## LLVM (Low Level Virtual Machine) Obfuscation (Control Flow Flattening)

### Pattern
```c
while (1) {
    if (i == 0xA57D3848) { /* block */ }
    if (i != 0xA5AA2438) break;
    i = 0x39ABA8E6;  // Next state
}
```

### De-obfuscation
1. GDB script to break at `je` instructions
2. Log state variable values
3. Map state transitions
4. Reconstruct true control flow

**Key insight:** Control flow flattening replaces structured if/else/loops with a single dispatcher switch. The state variable is the key -- trace its values at runtime to reconstruct the original control flow graph without fighting the obfuscation statically.

---

## S-Box / Keystream Generation

### Fisher-Yates Shuffle (Xorshift32)
```python
def gen_sbox():
    sbox = list(range(256))
    state = SEED
    for i in range(255, -1, -1):
        state = ((state << 13) ^ state) & 0xffffffff
        state = ((state >> 17) ^ state) & 0xffffffff
        state = ((state << 5) ^ state) & 0xffffffff
        j = state % (i + 1) if i > 0 else 0
        sbox[i], sbox[j] = sbox[j], sbox[i]
    return sbox
```

### Xorshift64* Keystream
```python
def gen_keystream():
    ks = []
    state = SEED_64
    mul = 0x2545f4914f6cdd1d
    for _ in range(256):
        state ^= (state >> 12)
        state ^= (state << 25)
        state ^= (state >> 27)
        state = (state * mul) & 0xffffffffffffffff
        ks.append((state >> 56) & 0xff)
    return ks
```

### Identifying Patterns
- Xorshift32: shifts 13, 17, 5 (no multiplication constant)
- Xorshift64*: shifts 12, 25, 27, then multiply by `0x2545f4914f6cdd1d`
- Other common constant: `0x9e3779b97f4a7c15` (golden ratio)

**Key insight:** Recognize S-box generation by the Fisher-Yates shuffle pattern (loop counting down from 255, swap with PRNG-chosen index) and keystream generators by the xorshift constants. Once the PRNG family is identified, the algorithm is fully determined by its seed.

---

## SECCOMP/BPF Filter Analysis

```bash
seccomp-tools dump ./binary
```

### BPF Analysis
- `A = sys_number` followed by comparisons
- `mem[N] = A`, `A = mem[N]` for memory ops
- Map to constraint equations, solve with z3

```python
from z3 import *
flag = [BitVec(f'c{i}', 32) for i in range(14)]
s = Solver()
s.add(flag[0] >= 0x20, flag[0] < 0x7f)
# Add constraints from filter
if s.check() == sat:
    m = s.model()
    print(''.join(chr(m[c].as_long()) for c in flag))
```

**Key insight:** SECCOMP (Secure Computing Mode) filters encode flag validation as BPF bytecode operating on syscall arguments. Dump the filter with `seccomp-tools`, translate the comparisons and memory operations into z3 constraints, and solve for the flag without ever running the binary.

---

## Exception Handler Obfuscation

### RtlInstallFunctionTableCallback
- Dynamic exception handler registration
- Handler installs new handler, modifies code
- Use x64dbg with exception handler breaks

### Vectored Exception Handlers (VEH)
- `AddVectoredExceptionHandler` installs handler
- Handler decrypts code at exception address
- Step through, dump decrypted code

**Key insight:** Exception-handler-based obfuscation hides the real control flow inside SEH/VEH handlers that trigger on deliberate faults. Set breakpoints inside the exception handlers rather than on the faulting instructions to follow the actual execution path.

---

## Memory Dump Analysis

### When Binary Dumps Memory
- Check for `/proc/self/maps` reads
- Check for `/proc/self/mem` reads
- Heap data often appended to dump

### Known Plaintext Attack
```python
prologue = bytes([0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0x48, 0x89, 0xe5])
encrypted = data[func_offset:func_offset+8]
partial_key = bytes(a ^ b for a, b in zip(encrypted, prologue))
```

**Key insight:** When a binary reads `/proc/self/mem` or `/proc/self/maps`, it is dumping its own memory -- possibly after encrypting it. Use known function prologues (`endbr64; push rbp; mov rbp, rsp`) as known plaintext to recover the XOR key from the encrypted dump.

---

## Byte-Wise Uniform Transforms

**Pattern:** Output buffer depends on each input byte independently (no cross-byte coupling).

**Detection:**
- Change one input position → only one output position changes
- Fill input with a single byte → output buffer becomes constant

**Solve:**
1. For each byte value 0..255, run the program with that byte repeated
2. Record output byte → build mapping and inverse mapping
3. Apply inverse mapping to static target bytes to recover the flag

---

## x86-64 Gotchas

### Sign Extension
```python
esi = 0xffffffc7  # NOT -57

# For XOR: low byte only
esi_xor = esi & 0xff  # 0xc7

# For addition: full 32-bit with overflow
r12 = (r13 + esi) & 0xffffffff
```

### Loop Boundary State Updates
Assembly often splits state updates across loop boundaries:
```asm
    jmp loop_middle        ; First iteration in middle!

loop_top:                   ; State for iterations 2+
    mov  r13, sbox[a & 0xf]
    ; Uses OLD 'a', not new!

loop_middle:
    ; Main computation
    inc  a
    jne  loop_top
```

**Key insight:** Decompilers often get x86-64 sign extension and loop boundary state updates wrong. Always verify decompiled output against the raw assembly for operations involving `movsx`/`cdqe`, and check whether loop variables update before or after their use in each iteration.

---

## Custom Mangle Function Reversing

**Pattern (Flag Appraisal):** Binary mangles input 2 bytes at a time with intermediate state, compares to static target.

**Approach:**
1. Extract static target bytes from `.rodata` section
2. Understand mangle: processes pairs with running state value
3. Write inverse function (process in reverse, undo each operation)
4. Feed target bytes through inverse → recovers flag

**Key insight:** When a binary mangles input in pairs with running state and compares to a static target, extract the target from `.rodata` and write the inverse function. Process the target bytes in reverse order, undoing each operation, to recover the original input.

---

## Position-Based Transformation Reversing

**Pattern (PascalCTF 2026):** Binary transforms input by adding/subtracting position index.

**Reversing:**
```python
expected = [...]  # Extract from .rodata
flag = ''
for i, b in enumerate(expected):
    if i % 2 == 0:
        flag += chr(b - i)   # Even: input = output - i
    else:
        flag += chr(b + i)   # Odd: input = output + i
```

---

## Hex-Encoded String Comparison

**Pattern (Spider's Curse):** Input converted to hex, compared against hex constant.

**Quick solve:** Extract hex constant from strings/Ghidra, decode:
```bash
echo "4d65746143..." | xxd -r -p
```

---

## Signal-Based Binary Exploration

**Pattern (Signal Signal Little Star):** Binary uses UNIX signals as a binary tree navigation mechanism.

**Identification:**
- Multiple `sigaction()` calls with `SA_SIGINFO`
- `sigaltstack()` setup (alternate signal stack)
- Handler decodes embedded payload, installs next pair of signals
- Two types: Node (installs children) vs Leaf (prints message + exits)

**Solving approach:**
1. Hook `sigaction` via `LD_PRELOAD` to log signal installations
2. DFS through the binary tree by sending signals
3. At each stage, observe which 2 signals are installed
4. Send one, check if program exits (leaf) or installs 2 more (node)
5. If wrong leaf, backtrack and try sibling

```c
// LD_PRELOAD interposer to log sigaction calls
int sigaction(int signum, const struct sigaction *act, ...) {
    if (act && (act->sa_flags & SA_SIGINFO))
        log("SET %d SA_SIGINFO=1\n", signum);
    return real_sigaction(signum, act, oldact);
}
```

See [patterns-runtime.md](patterns-runtime.md) for malware patching, multi-stage shellcode, timing/signal oracles, and CTF writeup techniques.

---

## Sprintf-built expected string uses varargs register order

- Date: 2026-11-25
- Challenge type: Stripped PIE x86-64 ELF that builds the expected command at runtime with sprintf from separate .rodata string pieces and compares it with strcmp
- Symptom / obstacle: The expected input was not a single stored string. Main passed a format string and three separate .rodata pointers to sprintf, so the user-visible pieces gave no reliable ordering by themselves.
- What failed and why: Concatenating the .rodata pieces in ascending address order produced a candidate that the binary rejected with its failure message; the actual argument order was the reverse of the address order.
- What worked: Located main from the entry point's __libc_start_main argument, read the sprintf call, and applied the SysV x86-64 call convention: rdi is the destination, rsi the format, then rdx, rcx, and r8 are the first varargs. Reading the three pieces in register order and applying the format reconstructed the accepted command. Replaying the candidate produced the success message.
- Generalizable rule and prerequisites: When a stripped binary sprintf-builds its expected input from separate .rodata pieces, order the pieces by the varargs registers (rdx, rcx, r8, r9 on SysV x86-64), not by their addresses, and replay the candidate against the checker. Adjacent constants may be stored in reverse order.

[Verified evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-sprintf-built-expected-string-uses-varargs-register-order---sprintf-built-expected-string-uses-varargs-register-order).

---

## Packed rand outputs truncate at the destination width

- Date: 2026-11-25
- Challenge type: One-shot number-guessing binary seeded with srand(time(NULL)) that packs three glibc rand() outputs into a 64-bit value
- Symptom / obstacle: The expected number was assembled from three 31-bit rand() outputs at shifts 0, 31, and 62. A direct Python composition produced a value wider than the C destination, and the last shift contributes only the low bits of that output.
- What failed and why: A fixed guess produced the failure message. Composing the outputs without applying the C destination width does not mirror the binary's expression, because the shift by 62 discards all but two bits of the third output.
- What worked: Loaded the same libc through ctypes, seeded it with the launch second, consumed the three rand() calls in order, applied the same shifts, and masked the result to 64 bits. Feeding that value within the same second printed the local flag marker; the fixed guess did not.
- Generalizable rule and prerequisites: When reproducing a C expression that packs PRNG outputs into a fixed-width integer with shifts, mirror each shift and mask the final value to the C destination width; a shift near the width discards that output's high bits. Seed the same libc and consume the calls in the same order.

[Verified evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-packed-rand-outputs-truncate-at-the-destination-width---packed-rand-outputs-truncate-at-the-destination-width).

---

## Custom RC4-like chat protocol reversed from a stripped binary

- Date: 2026-11-25
- Challenge type: Stripped PIE chat client plus a pcap of its TCP traffic, using a per-packet 32-bit key and a custom stream cipher
- Symptom / obstacle: The binary was stripped and linked only against libc and pthread. Each packet began with a changing four-byte value, a four-byte length, and random-looking data, with no visible key exchange.
- What failed and why: Treating the four-byte header as a timestamp or XORing with a time-seeded rand sequence did not decrypt the packets. Concatenating payloads or assuming a plain repeating XOR also failed.
- What worked: Disassembled the send path and found a four-byte key generated by two rand calls, followed by an eight-byte header and a payload XORed by a custom RC4-like generator. Reproduced the key schedule: twenty words from the 32-bit key using rotate-left by the low nibble, a twenty-byte permutation table, an eighty-byte transform through a 256-byte table with chained XOR, then RC4 KSA and PRGA with the eighty-byte key. Decrypting each captured payload with its header key recovered readable login and chat messages.
- Generalizable rule and prerequisites: When a binary protocol sends a plaintext per-packet key and an encrypted payload, reverse the key schedule from the send path, extract its constant tables, and reproduce the stream cipher to decrypt the capture. If the code is RC4-like, implement KSA and PRGA with the expanded key and XOR the ciphertext.

[Verified evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-custom-rc4-like-chat-protocol-reversed-from-a-stripped-binar---custom-rc4-like-chat-protocol-reversed-from-a-stripped-binary).

---

## Invert a nibble-expansion packer by pairing output bytes

- Date: 2026-11-25
- Challenge type: Custom packer that reads a plaintext flag, applies an alternating NOT/XOR layer and three nibble-expansion layers, then writes an encrypted blob
- Symptom / obstacle: The binary was a packer with anti-debugging and several decoy switch states. The encrypted file was eight times the plaintext length, and each expansion inserted key nibbles alongside the original data nibbles.
- What failed and why: Treating the expansion as a simple XOR or brute-forcing a password failed. The commented de-expansion helper used a different key schedule and did not recover the input directly.
- What worked: Reversed the expansion: each input byte is preserved as the low nibble of one output byte and the high nibble of the next, with an alternating shift deciding which side. Recovered the original nibbles from every output pair, repeated the inverse three times, then undid the alternating NOT/XOR layer. The result was the plaintext flag.
- Generalizable rule and prerequisites: When a packer expands each byte into two output bytes by splitting its nibbles and inserting key nibbles, invert it by recovering the preserved nibble from each output pair; the inserted key nibbles are not needed. Apply the inverse in reverse layer order, then undo the outer XOR/NOT layer.

[Verified evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-invert-a-nibble-expansion-packer-by-pairing-output-bytes---invert-a-nibble-expansion-packer-by-pairing-output-bytes).

---

## Auto-vectorized byte transform recovered from scalar tail

- Date: 2026-12-03
- Challenge type: Stripped PIE ELF input checker with a ptrace anti-debug call, an in-place per-byte transform, and a static target comparison
- Symptom / obstacle: The transform was compiler-autovectorized into a large SSE2 block full of pcmpeqb, punpck, and packuswb operations, so the per-byte rule was not directly readable. The comparison folds every byte equality into one boolean, so a single wrong byte prints the denial message.
- What failed and why: No dynamic tracing was used: the binary calls ptrace(PTRACE_TRACEME) and exits with a cheating message when a tracer is already attached. Reading the SIMD block alone was slow and easy to misread, and brute force over the full 30-byte input is infeasible.
- What worked: Read the scalar remainder loop first: each byte is XORed with a constant, rotated left by three, then has the byte index added when the index is even and subtracted when it is odd. Checked the SIMD block's parity masks and confirmed it applies the same operation. Extracted the 30 static target bytes from .data, inverted each position (undo add or subtract, rotate right, XOR), and replayed the recovered input.
- Generalizable rule and prerequisites: For a checker whose transform is auto-vectorized, recover the per-byte semantics from the scalar tail loop instead of decoding the SIMD block first, confirm the vector body mirrors it including index-parity add or subtract, then invert the stored target bytes per index and replay the result against the binary.

[Verified evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-03-auto-vectorized-byte-transform-recovered-from-scalar-tail---auto-vectorized-byte-transform-recovered-from-scalar-tail).

---

## Post-check certificate keys off expected buffer

- Date: 2026-12-04
- Challenge type: Stripped PIE access-code checker with ptrace anti-debug and a certificate printed only on success
- Symptom / obstacle: The 16-byte access code was validated through a per-index transform of the form T[i] = A[i] XOR (i + code[i]) and compared with a static expected array B. The success certificate was then generated from T, which equals B after a passing comparison, not from the raw access code. Reconstructing the certificate with the recovered access code produced binary garbage.
- What failed and why: The first certificate reconstruction XORed the static certificate table with the recovered access-code bytes. The output was non-printable because the output loop indexes the transformed buffer with i mod 16, and that buffer holds the expected comparison bytes by the time the success path runs.
- What worked: Read the success-path loop to identify which buffer supplies its XOR key, inverted the per-index validation to recover the 16-byte access code, and generated the certificate by XORing the static table with the expected array B at i mod 16. Replaying the code made the binary print the certificate in the challenge flag format.
- Generalizable rule and prerequisites: When a checker prints a secret only after a comparison, trace which buffer keys the output. If the output loop reads the transformed buffer that passed memcmp rather than the raw user input, reconstruct the secret from the static expected array (equality is already required) and the exact index expression, then require printable output before accepting it. Prerequisites: the success path is only reached on equality, so the transformed buffer equals the expected array; confirm whether the output indexes the user input, the transformed buffer, or a separate table.

[Verified evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-04-post-check-certificate-keys-off-expected-buffer---post-check-certificate-keys-off-expected-buffer).

---

## Tiny stack-VM checker: symbolic solve with `ctf_quick.py vm-solve`

**Pattern:** a bytecode/op-list checker (hand-written VM, JS/Python interpreter, or lifted VM bytecode) that pushes constants, reads input bytes, applies stack arithmetic/XOR/compare, and branches on failure. When the op set is small and the program is straight-line or per-character, translate it to a JSON instruction list and let z3 solve it instead of inverting by hand.

**Instruction ISA** (`vm_solve`; MCP tool `vm_solve(program, input_len, prefix=...)`):

- `["push", n]` — push constant (unsigned 64-bit)
- `["in"]` / `["in", i]` — push next / indexed input byte (8-bit; sequential by default)
- `["dup"]`, `["swap"]`, `["drop"]`, `["over"]`
- `["add","sub","mul","xor","and","or","mod","shl","shr","neg","not"]`
- `["eq","ne","lt","gt","le","ge"]` — push 1/0 (Bool while symbolic)
- `["jz", addr]`, `["jnz", addr]` — pop condition, jump or fall through
- `["accept"]`, `["reject"]`, `["halt"]`

Branches on symbolic conditions fork with path constraints (bounded); accepting paths are solved with z3 and the model is re-checked by a concrete interpreter. `--prefix flag{` pins known bytes; printable ASCII is assumed unless `--no-printable`.

**Example — per-character check loop:**

```json
[["in"],["push",102],["eq"],["jz",21],
 ["in"],["push",108],["eq"],["jz",21],
 ...,
 ["accept"],["reject"]]
```

```bash
python3 scripts/ctf_quick.py vm-solve prog.json --length 20 --prefix 'flag{' --json
```

**Workflow:** dump or hand-transcribe the op list exactly (mind the stack order of binary ops: the second popped value is the right operand), run `vm-solve`, then replay the returned input through the real checker. If the VM uses memory/loops over an array or mixed widths, fall back to angr/emulation ([tools-dynamic.md](tools-dynamic.md), [unicorn-emulation.md](unicorn-emulation.md)).
