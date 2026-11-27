# wifi_mcp — 给 AI 用的 Android 远程调试 MCP

在 Android（root）上跑一个 **ELF**，它本身就是 MCP 服务端；服务器给它发一个 **MCP token 调试地址**；
其他设备上的 AI（Claude Code / Cursor / Claude Desktop …）用这个地址连进来，就能以 root 身份调试这台手机。

```
 AI 客户端 ──HTTPS(MCP)──►  relay 服务器  ◄══ WebSocket(出站, 压缩) ══  mcpd (Android, root)
 (Streamable HTTP / SSE)   令牌/路由/转发      设备主动连出，不需要公网 IP/端口映射
```

* `mcpd`（设备端）：静态 ELF，无需 NDK/libc；以 root 运行；**没有本地 agent**，工具直接在本机执行。
* `relay`（服务器端）：发 token、收设备的 WS 长连接、把 AI 的 MCP 请求多路复用转发给设备。

## 快速开始

### 1. 服务器

```sh
make relay                                  # dist/relay-linux-amd64 / arm64
./relay -listen :8080 -public-url https://mcp.example.com -enroll-key 你的口令 -trust-proxy
# 不给 -enroll-key 会自动生成并保存到 relay-data.json（日志里打印一次）
```

务必放在 TLS 后面（`-tls-cert/-tls-key` 或 nginx/Caddy）：MCP 地址里的 token 就是密码。nginx 示例：

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;       # WebSocket
    proxy_set_header Connection $connection_upgrade;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;                          # SSE
    proxy_read_timeout 3600s;
}
```

### 2. 手机（需要 root）

```sh
make android                                 # dist/mcpd-android-{arm64,arm,x86_64}
scripts/android_run.sh https://mcp.example.com 你的口令 arm64   # adb push + su 启动
```

或手动：

```sh
adb push dist/mcpd-android-arm64 /data/local/tmp/mcpd
adb shell su -c 'chmod 755 /data/local/tmp/mcpd'
adb shell su -c 'cd /data/local/tmp && nohup ./mcpd -server https://mcp.example.com -enroll-key 你的口令 >mcpd.log 2>&1 &'
adb shell su -c 'cat /data/local/tmp/mcpd.log'
```

启动后打印（也可随时 `mcpd -show` 重新查看）：

```
==================== wifi-mcp device online ====================
 device : Pixel 7 (id 0949c4b65a34, uid=0)
 MCP URL: https://mcp.example.com/mcp/mcp_xxxxxxxx…   (Streamable HTTP)
 SSE URL: https://mcp.example.com/sse/mcp_xxxxxxxx…   (legacy SSE clients)
```

首次运行向服务器注册，之后设备把自己的身份存在 `/data/local/tmp/mcpd-state.json`，**重启后地址不变**。
要换地址：`mcpd -rotate`（旧地址立即失效）；要限时：`mcpd -ttl 24h`。

### 3. AI 端

```sh
claude mcp add --transport http my-phone "https://mcp.example.com/mcp/mcp_xxxxxxxx…"
```

或任何支持远程 MCP 的客户端：`{"mcpServers":{"my-phone":{"url":"https://…/mcp/mcp_…"}}}`；
老客户端只支持 SSE 时用 SSE URL。也支持 `Authorization: Bearer <token>` + `POST /mcp`。

## 工具（刻意精简：执行 + 文件 + 后台进程 已覆盖 99%）

| 工具 | 作用 |
|---|---|
| `shell_exec` | 执行命令，返回 exit code / stdout / stderr。`logcat -d`、`dumpsys`、`getprop`、`pm`、`am`、`cmd`、`screencap`、`ip`、`iptables`… 全靠它。超时/客户端断开会 **杀整个进程组** |
| `proc_start` `proc_read` `proc_write` `proc_kill` `proc_list` | 长驻/交互进程：1 MiB 环形缓冲、游标增量读取、可 `wait_ms` 阻塞等输出、写 stdin |
| `fs_write` | **推文件**：utf8 / base64，`append` 分块续传，`mode`、`mkdirs`；返回分块 sha256 |
| `fs_read` | 拉文件：二进制自动 base64，`offset`（负数=tail）分页，可读 `/proc` `/sys` |
| `fs_list` `fs_stat` | 列目录（含 uid:gid）；stat（含 SELinux 上下文，`sha256:true` 校验推送） |
| `fs_delete` | 删除；拒绝 `/` `/system` `/data` 等系统根目录（`shell_exec` 不受限） |

`-readonly`：只暴露只读工具（`proc_read/proc_list/fs_read/fs_list/fs_stat`），不含 shell 和写入。

## 转发优化

* **单条 WS 多路复用**：每个 AI 会话一个 `sid`，请求带 `corr`，relay 不解析设备的响应，只按 `(sid,corr)` 路由。
* **批量写**：写 socket 时排队的小帧合并成一条消息（空闲时零延迟），提升压缩率、减少包数。
* **压缩**：设备⇄relay 用 permessage-deflate（带上下文接管）；relay→AI 的 JSON > 1 KiB 用 gzip。
  实测（`TestCompressionSavesBytes`）：30 次 logcat 风格调用，设备链路 **161 KB → 5.4 KB（3.3%）**。
  这是重复度很高的日志文本，属最好情况；已压缩数据（PNG、apk）基本不会变小。
  内存开销约每设备 1.2 MiB，设备很多时用 `-ws-compression nocontext`。
* **取消传播**：AI 断开/取消请求 → `CANCEL` 帧 → 设备杀掉对应进程组。
* **长调用保活**：`tools/call` 且客户端接受 SSE 时用 SSE 应答，15 s 心跳防止代理超时。
* **背压与限额**：有界队列、单设备 32 会话、8 MiB 请求体、输出头尾截断（默认 256 KiB）。
* **断线重连**：设备指数退避（1→60 s，带抖动）；AI 会话能扛住短暂断线；掉线时在途请求立即报 `-32001`。
* **Android 适配**：Android 没有 `/etc/resolv.conf`，Go 静态程序会解析不了域名 —— mcpd 内置解析器
  （`getprop net.dns*`，`-dns` 可指定，兜底 223.5.5.5 / 119.29.29.29 / 8.8.8.8）并自动信任 `/system/etc/security/cacerts`。

协议细节见 [docs/PROTOCOL.md](docs/PROTOCOL.md)。

## 安全 —— 请读

* **持有 MCP URL = 对这台手机拥有 root shell。** 用 HTTPS，别贴进聊天/日志；怀疑泄露就 `mcpd -rotate`。
* token 256 位随机；relay 只存哈希；设备注册需要 `enroll-key`；失败认证按 IP 限流（10 次/分钟）。
* 设备端不隐藏、不自启动、不做持久化：启动即打印 URL，要停就 `pkill mcpd`。
* 只对你自己的设备使用。想限制能力：`-readonly`、`-ttl`、relay 的 `-max-ttl`。

## 参数速查

`mcpd`：`-server -enroll-key -name -state -ttl -rotate -readonly -max-output -dns -ca-file -compression takeover|nocontext|off -stdio -show -v`
（`MCPD_SERVER`、`MCPD_ENROLL_KEY` 环境变量等价，用环境变量可避免口令出现在 `ps` 里）

`relay`：`-listen -public-url -data -enroll-key -tls-cert -tls-key -trust-proxy -max-ttl -default-ttl -ws-compression -request-timeout -session-idle -max-sessions -v`
（`GET /healthz`；`GET /admin/devices` + `Authorization: Bearer <enroll-key>` 查看在线设备）

## 开发与测试

```sh
make test      # go vet + go test -race（含 relay+设备+HTTP 客户端的端到端测试）
make all       # 交叉编译全部产物到 dist/
```

## 已知限制

* **未在真机上验证**：端到端测试在 linux/amd64 上跑；arm64/arm 只做了交叉编译。
  请先用 `mcpd -v` 在你的设备上确认能连上，遇到问题把日志发来。
* 没有 PTY：交互式程序（vim/top）请用 `top -n1`、`proc_*` + 管道；`proc_start` 里能跑 `sh` 做简单交互。
* 仅支持 Linux/Android 目标（用了进程组与 `/proc`）。
* 设备端没有再做权限细分：能连上就是 root，细粒度策略请放在 relay 前面的网关做。
