# Technical Analysis: CVE-2026-143945

## Root Cause

The vulnerability is a **use-after-free (CWE-416)** in V8's iterative JSON parser.

V8's parser, `JsonParser::ParseJsonValue()`, keeps a stack of
`JsonContinuation` objects — one for every open `[` or `{`. Each continuation
owns a `HandleScope`. `HandleScope`s must be closed in **strict LIFO order**.

When `JSON.parse()` encounters certain syntax errors, it returns early
through macros like `EXPECT_RETURN_ON_ERROR` without unwinding this
continuation stack. The C++ runtime then destroys the `std::vector` holding
these continuations. On standard libraries like `libstdc++` and the MSVC STL,
the vector is destroyed **front-to-back**, which closes the **outermost**
`HandleScope` first.

`HandleScope::CloseScope` then frees every handle block allocated after that
scope opened — including blocks that inner scopes still point to. This is the
use-after-free. The freed memory is ordinary `malloc` memory, 8,176 bytes per
block, holding full-width V8 object pointers.

## From UAF to Type Confusion

The process continues to run with corrupted memory. When the application later
reuses the same string (e.g., calling `split()`), V8 may read a handle that now
points to freed memory. This manifests as a **type confusion**: `split()`
returns a `String` (often containing zero bytes) instead of an `Array`.

## Impact

- **Denial of Service (DoS)** — the corrupted memory can cause the process to
  crash (SIGSEGV / exit 139).
- **Remote Code Execution (RCE)** — a working exploit was reported to the
  Node.js team. It required an endpoint that echoes parsed JSON, the exact
  vulnerable binary, and no reverse proxy in front. The public PoC
  demonstrates the corruption, not code execution.

## References

- Node.js Advisory:
  https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability
- CVE Record: https://www.cve.org/CVERecord?id=CVE-2026-143945
- V8 Fix Commit: `c00d450dc6098c50b94569ec8ae8a5c0ca77cb7f`
