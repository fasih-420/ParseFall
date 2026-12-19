
---

## 🎯 Scope — what this PoC does and doesn't do

**✅ Does**:

- Trigger the use-after-free in V8's `HandleScope` management
- Cause a remote crash (DoS) with a single unauthenticated request
- Show the type confusion locally — `split()` returning a `String` where an
  `Array` is expected
- Work against any endpoint that calls `JSON.parse()` on the request body
  and reuses the string afterwards

**❌ Doesn't**:

- Achieve remote code execution

There **is** a working RCE 🔓. The Node.js team reproduced it privately and
credited the reporter. It requires:

- 🔄 An endpoint that echoes the parsed JSON back in its response (to control
  response size and leak addresses)
- 🎯 Adaptation to the exact target binary — the offsets and heap-grooming
  sequence are build-specific
- 🛡️ No reverse proxy in front (nginx blocks the demonstrated RCE, though not
  the crash)

That exploit has not been released. Everything in this repository is
publicly derivable from the advisory, the fix commit, and black-box testing.

---

## 🩺 If you run Node.js in production

**Patch.** Upgrade to **26.15.1 or later** 🚑. That's the only complete fix.

If you can't patch right away:

- 🧱 **Cap JSON depth at the proxy.** nginx, Envoy, Cloudflare, and AWS WAF all
  support body parsers that can reject deeply nested JSON before it reaches
  Node. A 100-level cap blocks this payload entirely.
- 📏 **Cap request body size.** The payload is ~40 KB at depth 10,000. A 64 KB
  body limit doesn't block the attack but limits how deep an attacker can
  go.
- 🚦 **Rate-limit malformed JSON.** Legitimate clients don't send
  `Content-Length: 40000` with 10,000 `[` characters. Alert on it.

⛔ **Don't** rely on `try/catch` around `JSON.parse()`. The corruption happens
inside V8 — the `SyntaxError` arrives after the heap is already damaged.

### 🚨 Signs you've been hit

- Node process exits with `SIGSEGV` (139) or `SIGILL` (132) under normal load
- Stderr shows `FATAL ERROR: Context::GetNumberOfEmbedderDataFields Not a
  native context`
- Event loop stops responding, then recovers after a supervisor restart
- A log line showing a request body with thousands of consecutive `[` or `{`

---

## 📚 Further reading

- 📄 **Node.js advisory**:
  https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability
- 🆔 **CVE record**:
  https://www.cve.org/CVERecord?id=CVE-2026-143945
- 🔧 **V8 fix**:
  `c00d450dc6098c50b94569ec8ae8a5c0ca77cb7f`
  (search for `EXPECT_RETURN_ON_ERROR` in `src/json/json-parser.cc`)
- ⬇️ **Node.js 26.15.1 download**:
  https://nodejs.org/dist/v26.15.1/

---

## ⚖️ Use it responsibly

⚠️ This is a working DoS tool. Pointing it at a host you don't own or don't
have written authorisation for is illegal in most places — U.S. CFAA, UK
Computer Misuse Act, Pakistan PECA 2016, and equivalents elsewhere.

The authors take no responsibility for misuse 🛑. If you're testing a service
you're responsible for, use `--dry-run` first to confirm the payload shape,
then run against a staging instance, not production.
