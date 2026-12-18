# CVE-2026-143945: Node.js JSON.parse() Memory Corruption (Type Confusion & DoS)

Reproduction of a critical memory-corruption vulnerability in the V8 JSON
parser shipped with **Node.js 26.0.0 – 26.15.0** (V8 14.6). A malformed,
deeply-nested JSON document makes `JSON.parse()` corrupt process memory,
**even though it throws a `SyntaxError` and the caller catches it**.

| Field | Value |
| :--- | :--- |
| **CVE** | CVE-2026-143945 |
| **Type** | Use-after-free (CWE-416) → Type Confusion → DoS |
| **Affected** | Node.js 26.0.0 – 26.15.0 |
| **Not Affected** | Node.js 22.x, 24.x; Node.js 26.15.1+ |
| **Fixed In** | Node.js 26.15.1 |
| **CVSS 3.0** | 9.8 (Critical) |

## What This Repository Demonstrates

- **Type Confusion** — After a caught `SyntaxError`, reusing the same string
  makes `String.prototype.split()` return a `String` (containing zero bytes)
  where an `Array` is required.
- **Remote DoS** — A single unauthenticated HTTP request crashes a minimal
  JSON service.

**What this repository does NOT demonstrate**: Remote code execution (RCE).
A working RCE exploit was reported to the Node.js team and reproduced by
them, but it is **binary-specific and not public**. The public impact of
this PoC is memory corruption and denial of service.

## Requirements

- A **vulnerable** Node.js build (26.0.0 – 26.15.0), optionally a **fixed**
  one (26.15.1+) for comparison.
- Python 3 (standard library only) for the remote trigger.

```bash
curl -O https://nodejs.org/dist/v26.15.0/node-v26.15.0-linux-x64.tar.xz
tar xf node-v26.15.0-linux-x64.tar.xz