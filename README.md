# wifi_mcp — 给 AI 用的 Android 远程调试 MCP（无需 HTTPS）

在 Android（root）上跑一个 **ELF**（`mcpd`），它本身就是 MCP 服务端；服务器（`relay`）给它发一个**调试地址**；
AI 机器上的 `mcpc` 用这个地址连进来，就能以 root 身份调试这台手机。**没有 HTTPS 也安全**：全程用自研组合的
WMS1 加密协议（Noise 握手 + ChaCha20-Poly1305，先压缩后加密），**服务器只转发密文，看不到命令和输出**。

```
 AI 客户端 ──stdio──► mcpc ═══ 端到端加密 (WMS1, 经 relay 转发) ═══► mcpd (Android, root)
 (Claude Code/Cursor…)        │                                       ▲
                              └──► relay 公网服务器 ◄═ 加密 WS (出站) ═╝   手机无需公网 IP/端口映射
```

* `mcpd` 设备端：静态 ELF，无需 NDK/libc；没有本地 agent，工具直接在本机以 root 执行。
* `relay` 服务器：认证设备、按路由转发密文、限流。不持有任何能解密业务流量的密钥。
* `mcpc` AI 端桥接：对 AI 客户端就是个普通 stdio MCP 服务器，对外做端到端加密。

## 快速开始

### 1. 服务器

```sh
make relay                                   # dist/relay-linux-amd64 / arm64
./relay -listen :8080 -enroll-key 你的口令
```

启动时会打印（并可直接复制到手机上用）：

```
relay WMS1 public key : ioJa9YX6ik7Gxf1P38TCpDhOtSzxjm_zJ3ya8ltaRlg
relay key fingerprint : SHA256:lL8MDpov/bP103QrGMw76ORQQ1DXrnq9whAlQJkrawA
on each device run    : mcpd -server wms://YOUR_SERVER:8080 -relay-key ioJa9YX6… -enroll-key <enroll-key>
```

默认**只开加密端点**；明文 HTTP 端点要显式 `-plain`（仅当前面有 HTTPS 时才用）。

### 2. 手机（需要 root）

```sh
make android                                 # dist/mcpd-android-{arm64,arm,x86_64}
scripts/android_run.sh wms://你的服务器:8080 <relay-public-key> 你的口令 arm64
```

或手动 `adb push` 后 `su -c 'cd /data/local/tmp && nohup ./mcpd -server wms://… -relay-key … -enroll-key … >mcpd.log 2>&1 &'`。
启动后打印：

```
 link   : WMS1 encrypted, relay key SHA256:lL8MDp…
 End-to-end encrypted address (use with mcpc on the AI machine):
   wms://你的服务器:8080/wms1_37xZGfi43KC0427M3ey5s…
   claude mcp add my-device -- mcpc wms://你的服务器:8080/wms1_37xZGfi…
```

地址里含配对密钥和设备公钥，**重启后不变**（身份存在 `/data/local/tmp/mcpd-state.json`，权限 0600）；
`mcpd -show` 重新查看；`mcpd -rotate` 立即作废旧地址换新。

### 3. AI 机器

```sh
make mcpc                                    # dist/mcpc-{linux,darwin,windows}-*
claude mcp add my-device -- /path/to/mcpc wms://你的服务器:8080/wms1_…
```

任何支持 stdio MCP 的客户端都行（Cursor / Claude Desktop：`{"command":"mcpc","args":["wms://…"]}`）。
设备掉线时 `mcpc` 会立即给在途调用返回错误，设备回来后下一次请求自动重连。

## 工具（刻意精简：执行 + 文件 + 后台进程 已覆盖 99%）

| 工具 | 作用 |
|---|---|
| `shell_exec` | 执行命令，返回 exit code / stdout / stderr。`logcat -d`、`dumpsys`、`getprop`、`pm`、`am`、`cmd`、`screencap`、`ip`、`iptables`… 全靠它。超时/客户端断开/取消会**杀整个进程组** |
| `proc_start` `proc_read` `proc_write` `proc_kill` `proc_list` | 长驻/交互进程：1 MiB 环形缓冲、游标增量读取、`wait_ms` 阻塞等输出、写 stdin |
| `fs_write` | **推文件**：utf8 / base64，`append` 分块续传，`mode`、`mkdirs`，返回分块 sha256 |
| `fs_read` | 拉文件：二进制自动 base64，`offset`（负数=tail）分页，可读 `/proc` `/sys` |
| `fs_list` `fs_stat` | 列目录（含 uid:gid）；stat（含 SELinux 上下文，`sha256:true` 校验推送） |
| `fs_delete` | 删除；拒绝 `/` `/system` `/data` 等系统根目录（`shell_exec` 不受限） |

`-readonly`：只暴露只读工具，不含 shell 和写入。并发超过 64 的调用会排队（最多 256），不会报错。

## 安全模型（详见 [docs/SECURITY.md](docs/SECURITY.md)）

| 谁 | 能看到 |
|---|---|
| 网络上的窃听/篡改者 | 只有密文和元数据（大小、时间、IP）；注入、篡改、重放、乱序都会被发现 |
| **relay 服务器本身** | 设备注册信息、设备名；**看不到也伪造不了** MCP 命令和输出 |
| 拿到地址（`wms1_…`）的人 | **等于拿到手机 root**——地址就是凭据，泄露了就 `mcpd -rotate` |

* 设备⇄服务器：`Noise_NK`，设备固定（pin）服务器公钥，**公钥不对就拒绝连接并报错退出**，不会降级。
* AI⇄设备：`Noise_NKpsk0` 端到端，设备公钥写在地址里（防服务器冒充设备），配对密钥作 PSK（只有持有地址的人能握手）。
* 每连接新临时密钥（前向保密），每 65536 条记录自动换密钥，任何一位被改都会使会话终止（有逐位翻转测试）。
* 默认拒绝明文：不带 `-relay-key` 的 `http://`/`ws://` 连接，设备端直接拒绝；`-allow-plain` 才放行。
* 失败认证按 IP 限流；设备端限制握手速率，避免被人拿着路由号消耗手机 CPU。
* **没有独立安全审计**：握手用的是成熟的 Noise 实现，但"Noise + 压缩记录层"这个组合只有自己的测试。
  数据很重要就请找人审一遍，或者在 relay 前面再加真 TLS（`wmss://` 照常工作，WMS1 跑在 TLS 里面）。

## 性能与转发优化

* **一条 WS 多路复用**多个 AI 会话；relay 对加密会话只搬字节，不解析。
* **批量写**：写 socket 时排队的小帧合并成一次（空闲时零延迟）。
* **先压缩后加密**：每方向一条持久 deflate 流（带上下文），小而重复的 JSON/日志缩到 1/3 ~ 1/10。
  实测：30 次 logcat 风格调用，明文 WS 压缩链路 161 KB → 5.4 KB；WMS1 记录层 4 KB 日志消息 10.9×，190 B 的小 JSON 3.1×
  （< 128 B 的消息不压缩，避免反而变大）。已压缩的数据（PNG/apk）基本压不动。
* 密码学开销很小：每条消息约 +19 字节；1 KiB 消息加解密含分帧约 160 MB/s，瓶颈是网络而不是 CPU。
* **取消传播**：AI 取消/断开 → 设备杀掉对应进程组。**断线重连**：设备指数退避（1→60 s，带抖动）；relay 重启后同一地址继续可用。
* **Android 适配**：无 `/etc/resolv.conf` 时内置 DNS（`getprop net.dns*`，`-dns` 可指定，兜底 223.5.5.5 / 119.29.29.29 / 8.8.8.8），自动信任系统 CA。

## 若前面有 HTTPS（可选的明文模式）

`relay -plain` 额外开放 `/mcp`（Streamable HTTP）、`/sse`（旧 SSE），设备不带 `-relay-key` 用 `https://` 连接，
AI 端直接 `claude mcp add --transport http dev https://…/mcp/mcp_…`，不需要 `mcpc`。此模式下 relay 能看到明文。
nginx 要转发 WebSocket（`Upgrade`）并 `proxy_buffering off; proxy_read_timeout 3600s;`。

## 参数速查

`mcpd`：`-server -relay-key -enroll-key -name -state -rotate -readonly -max-output -dns -ca-file -no-compress -allow-plain -ttl -compression -stdio -show -v`
（`MCPD_SERVER`、`MCPD_RELAY_KEY`、`MCPD_ENROLL_KEY` 环境变量等价；用环境变量可避免口令出现在 `ps` 里）

`relay`：`-listen -public-url -data -enroll-key -plain -tls-cert -tls-key -trust-proxy -max-ttl -default-ttl -ws-compression -request-timeout -session-idle -max-sessions -v`
（`GET /healthz`；`GET /admin/devices` + `Authorization: Bearer <enroll-key>` 查看在线设备，不含任何令牌）

`mcpc`：`mcpc [-no-compress] [-v] <wms://host:port/wms1_…>`（或 `MCPC_ADDRESS`；日志走 stderr，stdout 只有协议）

## 开发与测试

```sh
make test      # go vet + go test -race：单元测试 + relay/设备/桥接的端到端测试
make all       # 交叉编译全部产物到 dist/
```

端到端测试里包含：抓 relay 所有 socket 的字节（解掩码后）确认命令、令牌、密钥、口令都不出现；
同样的抓包在明文模式下**能**看到它们（证明检查有效）；翻转一位密文会话即终止并自动恢复；
错误地址/错误公钥被拒；取消与断开会杀掉设备上的进程；握手洪泛被限流；relay 重启后地址不变。

## 已知限制

* **未在真机上验证**：测试在 linux/amd64 上跑；arm64/arm 只做了交叉编译。请先在手机上 `mcpd -v` 试连一次。
* 没有 PTY：交互式程序（vim/top）请用 `top -n1` 或 `proc_*`。
* 设备端只支持 Linux/Android（进程组、`/proc`）；`mcpc` 支持 Linux/macOS/Windows。
* 没有流量填充：消息大小和时间对窃听者可见（见 SECURITY.md）。
* 地址即凭据，没有按用户区分的权限；要细粒度策略请放在 relay 前面的网关做。
