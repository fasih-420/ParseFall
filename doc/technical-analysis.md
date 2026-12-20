# Technical Analysis: CVE-2026-143945

## Root Cause

The vulnerability is a **use-after-free (CWE-416)** in V8's iterative JSON parser.

`JsonParser::ParseJsonValue()` maintains a `std::vector<JsonContinuation>` where
each `JsonContinuation` owns a `HandleScope` for a nesting level. `HandleScope`s
must be destroyed in strict LIFO order.

When `Expect()` fails, the `EXPECT_RETURN_ON_ERROR` macro returns `{}` directly
on six error paths without unwinding the continuation stack. The C++ runtime
then destroys the vector. On `libstdc++` (Linux) and MSVC STL, `std::vector`
destroys elements **front-to-back**, closing the **outermost `HandleScope` first**.

`HandleScope::CloseScope()` and `DeleteExtensions()` then free all handle blocks
allocated after that scope opened — including blocks still referenced by inner
scopes. Those freed blocks are ordinary `malloc` memory (8,176 bytes each)
holding full-width V8 object pointers.

## From UAF to Type Confusion

After `JSON.parse()` throws `SyntaxError`, the V8 heap is already corrupted.
If the application reuses the same body string (e.g., `body.split("\n")`),
V8 reads the corrupted handle and interprets an `Array` as a `String`.

Observed local result on Node `26.15.0`:

- `typeof parts === "string"`
- `Array.isArray(parts) === false`
- `parts.length === 3` (reads `[1,` from the payload buffer)
- Fixed build `26.15.1`: `isArray === true`, `length === 10001`

### Remote trigger condition

Parsing the JSON body alone does **not** guarantee a crash. On a vulnerable
build the heap is corrupted after `JSON.parse()` throws, but the process
crashes only when application code subsequently reuses the request body /
corrupted value (e.g., `body.split()`, string operations, logging/echoing the
body). An endpoint that catches the error and immediately sends `400` without
touching the body again may survive even on Node `26.15.0`.

This is why `poc/remote_poc.py` can report a normal HTTP response against a
vulnerable build: either the endpoint did not reuse the body, or a proxy
absorbed the request. A `400` response is not proof that the target is patched.

## Testing Results (Local, Official Linux x64 Builds)

All tests below were performed locally; no live third-party service was
targeted.

### 1. Value-type dependence

The bug is triggered specifically on V8's **numeric JSON parsing path**:

| Prefix | Type | Result on 26.15.0 |
| :--- | :--- | :--- |
| `[0,` `[1,` `[-1,` `[0.1,` `[1.5e2,` `[9999,` | Number | Crash / fatal V8 error |
| `[123,` | Number | Deterministic type confusion (20/20: string, false, len=5) |
| `[1.0,` `[1e5,` | Float | Type confusion (string, len=5) |
| `[1234,` | Number | Mixed crash / hang / null-byte string |
| `[true,` `["x",` `[null,` | Boolean/String/Null | No corruption (`object`, `isArray=true`, `len=10001`) |

### 2. Non-determinism and crash signatures (`[1234,`, 10 runs with priming)

- `CRASH` (0-byte response): 5/10
- `HANG` (timeout, event-loop wedge): 3/10
- `Response` (`type=string`, `len=6`, value `\u0000\u0000\u0000\u0000\u0000\u0000`): 2/10

Crash variants observed:
- `FATAL ERROR: Context::GetNumberOfEmbedderDataFields Not a native context`
  followed by `IOT instruction` (SIGILL)
- Raw `segmentation fault` (SIGSEGV)
- `trace trap` (SIGTRAP)

### 3. Heap spray test

Spraying a valid request containing 100 KB of `"Z"` (`0x5a`) immediately before
the `[1234,` trigger did **not** leak `0x5a` bytes into `parts_value`.
The corrupted pointer read zeroed pages (`\u0000`), indicating the OOB read
targets fresh/uninitialized allocator memory rather than the attacker spray.

## Impact & RCE Boundary

- **Public PoC impact:** Remote unauthenticated Denial of Service (when the
  target reuses the body after the failed parse) + local type confusion.
- **RCE:** Reproduced privately by the Node.js team under three conditions:
  1. A reflect-back endpoint that echoes parsed JSON in the response.
  2. Binary-specific offsets and heap-grooming sequence for the exact build.
  3. No reverse proxy in front (nginx blocked the demonstrated RCE, not the crash).
- **Public status:** No public RCE exploit exists.

## References

- Node.js Advisory:
  https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability
- CVE Record: https://www.cve.org/CVERecord?id=CVE-2026-143945
- V8 Fix Commit: `c00d450dc6098c50b94569ec8ae8a5c0ca77cb7f`
