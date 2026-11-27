# Device ⇄ relay protocol (`wifimcp.v1`)

One WebSocket per device (`GET /ws/device`, subprotocol `wifimcp.v1`,
permessage-deflate negotiated when both sides allow it).

## Handshake (JSON text messages)

```
device → relay  {"t":"hello","v":1,"enroll_key":"…" | "secret":"dsk_…","name":"Pixel","meta":{…},"rotate":false,"ttl":86400}
relay  → device {"t":"welcome","device_id":"…","secret":"dsk_…"(first time),"token":"mcp_…"(new/rotated),"base":"https://…","expires":1795870000,"resumed":true}
             or {"t":"error","code":"bad_enroll_key|unknown_device|rate_limited|bad_hello","message":"…"}
```

* First run: `enroll_key` → relay creates the device, returns `secret` (device's
  private identity) and `token` (the secret half of the public MCP URL).
* Later runs: `secret` only → same token, same URL. `rotate:true` (or an expired
  token) issues a new token and kills the old URL and its sessions.
* The relay stores SHA-256 hashes only.

## Data plane (binary messages = batches of frames)

```
frame := type:u8  sid:uvarint  [corr:uvarint]  [len:uvarint  payload]
```

| type | name   | dir | corr | payload | meaning |
|-----:|--------|-----|:----:|:-------:|---------|
| 1 | OPEN   | R→D |   |   | new MCP client session `sid` |
| 2 | REQ    | R→D | ✓ | ✓ | JSON-RPC request; answer with RESP of same `corr` |
| 3 | NOTIF  | R→D |   | ✓ | JSON-RPC notification / client response |
| 4 | RESP   | D→R | ✓ | ✓ | JSON-RPC response |
| 5 | EVENT  | D→R |   | ✓ | JSON-RPC notification for `sid` (0 = every session) |
| 6 | CLOSE  | both |  |   | session ended |
| 7 | CANCEL | R→D | ✓ |   | client gave up on `corr` — abort the work (kills the process group) |

Design points

* **The relay never parses responses.** It routes by `(sid, corr)`; only the
  small client→relay requests are parsed (to learn the JSON-RPC id/method).
* **Batching.** A writer goroutine coalesces everything queued while the socket
  is busy into one WebSocket message → fewer syscalls/TCP segments, and a
  better deflate ratio. No artificial delay when the link is idle.
* **Compression.** permessage-deflate with context takeover (shared 32 KiB
  window across messages — repetitive logcat/dumpsys output shrinks to a few %).
  Towards AI clients: gzip on JSON bodies > 1 KiB.
* **Back-pressure.** Bounded queues; `send` fails after 5 s (HTTP 429 /
  JSON-RPC error) instead of buffering without limit.
* **Liveness.** Ping from both ends (device 20 s, relay 25 s); the device
  reconnects with jittered exponential backoff (1 s → 60 s). In-flight requests
  fail with JSON-RPC error `-32001` when the link drops; AI sessions survive
  short reconnects (the device recreates unknown sessions lazily).
* **Resource limits.** 32 MiB max WebSocket message, 8 MiB max HTTP body, 32
  sessions/device, tool output truncated head+tail (default 256 KiB).
