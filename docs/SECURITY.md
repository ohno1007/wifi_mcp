# WMS1 — encryption without TLS

Everything here exists because the relay is often reachable only over plain
HTTP/WS (no domain, no certificate). WMS1 makes that safe **without inventing
cryptography**: the handshake is the [Noise Protocol Framework][noise]
(`github.com/flynn/noise`), the record layer is a plain AEAD stream with
counter nonces.

```
Noise_NK_25519_ChaChaPoly_BLAKE2s          device ⇄ relay        (link)
Noise_NKpsk0_25519_ChaChaPoly_BLAKE2s      mcpc   ⇄ device       (end-to-end, relay only forwards)
```

ChaCha20-Poly1305 is fast in software, which matters on phones without AES
instructions (older 32-bit ARM). Benchmarks on a small x86 VM, `go test -bench`:
≈160 MB/s for 1 KiB messages including AEAD + framing, ≈780 MB/s of compressible
text with deflate; the network is the bottleneck, not the cipher.

## Who can see what

| Observer | Link device⇄relay | E2E mcpc⇄device |
|---|---|---|
| Passive/active network attacker | ciphertext only; cannot inject, alter, replay or reorder | same |
| **The relay itself (or its host)** | sees the link plaintext: hello, enroll key, device name/meta, **but not** MCP traffic | **ciphertext only**; cannot read, forge or run commands |
| Someone who learns the *address* (`wms1_…`) | — | **can control the device** (the address is the credential) → rotate with `mcpd -rotate` |
| Someone who learns only the relay public key | nothing (it is public) | nothing |

Not hidden: that a device/bridge exists, IP addresses, message sizes and timing,
the E2E *route id* (a one-way hash of the pairing secret, visible in the
WebSocket URL), the device's name and OS metadata (visible to the relay).

## Keys and addresses

* **Relay key** (X25519, generated once, stored in the relay's data file, 0600).
  The relay prints its public key and fingerprint at startup. A device is given
  it with `--relay-key` ("pinning", like an SSH host key). A wrong key makes the
  device stop with `relay_key_mismatch` — it never falls back to something weaker.
* **Device key** (X25519, generated on first run, in `mcpd-state.json`, 0600).
* **Pairing secret** `K` (32 random bytes, same file). Derived values:
  `route = HMAC(K,"wms1 route")[:16]` (what the relay sees) and
  `psk = HMAC(K,"wms1 psk")` (never leaves the two endpoints).
* **Address** = `wms://relay:port/wms1_<base64url(K ‖ devicePublicKey)>`.
  It carries the secret and the device's public key, so `mcpc` can authenticate
  the *device* without trusting the relay, and the device authenticates the
  *client* by PSK. `mcpd -rotate` makes a new `K` (old address dies at once).

## Handshake properties (from the Noise patterns)

* Server/device authentication through a key the initiator already knows (NK).
* Forward secrecy: fresh ephemeral keys on both sides every connection; the
  session keys cannot be recovered from the static keys later. (The first
  handshake payload is only protected by the static-key DH; it carries nothing
  secret — in the link handshake the hello with enroll key/secret is sent *after*
  the handshake for exactly this reason.)
* A responder with the wrong static key, or an initiator with the wrong PSK,
  fails at the first message; the device answers with nothing but a rejection
  (the relay counts these per IP and blocks after 10/min) and rate-limits the
  handshakes it is willing to compute (20/s, burst 40).
* Replaying a recorded first message yields nothing: the attacker lacks the
  ephemeral private key needed to read the reply.
* The PSK is mixed into the key schedule. As a side effect a recorded E2E
  session stays confidential even against an attacker who later breaks X25519,
  as long as the pairing secret never leaked (standard Noise PSK property; not
  separately analysed here). X25519 alone is not post-quantum.

## Record layer

```
message := uvarint(len(plain)) ‖ body              body = plain | deflate(plain)
record  := ChaCha20-Poly1305( flags ‖ chunk )      ≤ 65535 bytes, nonce = counter
flags   : bit0 last record of message, bit1 body is compressed, other bits must be 0
```

* Any failed authentication (bit flip, replay, drop, reorder, truncation) is
  fatal for the session; tests flip every single bit of a record.
* Both directions rekey (Noise `REKEY`) every 65,536 records.
* Size limits: 64 KiB per WebSocket message on WMS1 connections (so an
  unauthenticated peer can never make us buffer more), 64 KiB per message until
  the hello is verified, 32 MiB per logical message afterwards.
* **Compression happens before encryption** with one persistent deflate stream
  per direction (sync-flushed per message). That is what shrinks small repetitive
  JSON/log messages ~3–10×, which an encrypted channel normally forfeits.
  Messages under 128 bytes are not compressed (it would grow them). Like any
  compress-then-encrypt scheme this leaks plaintext compressibility through
  message sizes; only the authenticated peer can choose plaintext, so the
  CRIME/BREACH attack model (attacker-chosen data next to a secret) does not
  apply, but the length side channel exists. `--no-compress` turns it off.

## What this does NOT give you

* No padding: sizes and timing are visible.
* No per-user identity: everyone with the address is the same principal.
* The relay learns device metadata and can drop/delay traffic or refuse service.
* A compromised **device** or **AI machine** is game over by definition.
* The first `--relay-key` must reach the device over a channel you trust
  (copy it from the relay's console; compare fingerprints).
* The composition (Noise + this record layer) has tests but **no independent
  audit**. If this protects something valuable, have it reviewed — or put the
  relay behind real TLS as well (`wmss://`/`https://` still work; WMS1 then
  rides inside TLS).

[noise]: https://noiseprotocol.org
