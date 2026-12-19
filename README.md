# 🧨 ParseFall

A proof-of-concept for **CVE-2026-143945** — the Node.js V8 JSON parser bug
that shipped between **26.0.0** and **26.15.0** and was fixed in **26.15.1**.

The interesting part isn't that a malformed JSON document crashes Node. It's
*when* it crashes: **inside `JSON.parse()`, before the `SyntaxError` ever
reaches your `catch` block** 💥. The damage is already done by the time your
error handler runs.

⚠️ **For authorised testing and research only.** Use only against systems you
own or have explicit written permission to test.

---

## 📂 What's here

| Path | What it does |
| :--- | :--- |
| 🧪 `poc/local_poc.js` | Runs the payload against your local Node, shows the type confusion |
| 🖥️ `poc/http-target.js` | A tiny Express-free HTTP server that JSON-parses request bodies |
| 🚀 `poc/remote_poc.py` | Sends the payload over the wire to an HTTP endpoint |
| 📖 `doc/technical-analysis.md` | Deep dive on the `HandleScope` use-after-free |

⚠️ Node.js `26.15.0` and `26.15.1` tarballs are not committed (see `.gitignore`);
grab them from `nodejs.org/dist/` if you want to reproduce locally.

---

## 📋 Prerequisites

- **Node.js 26.0.0 – 26.15.0** (vulnerable build) — or **26.15.1+** (fixed) for comparison
- **Python 3** (standard library only) — no `pip install` needed

**Step 1 — Download a vulnerable Node build 📦**
