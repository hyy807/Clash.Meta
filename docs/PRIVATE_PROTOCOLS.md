# 私有协议支持（FlClash 内核）

来源：`私有协议移植规范`（sing-box 参考实现）移植到 mihomo。**X365 保持本仓库既有实现不变**——规范里的 x365 是旧版，已被现有可用实现取代。

## 节点配置

```yaml
# Heysocks（原 type: xhttp，明文 TCP + XStream，不是 Xray XHTTP，也不走 TLS）
- name: hs01
  type: heysocks          # 别名 just4test
  server: node.example.com
  port: 443
  password: "<seed>:<hex extra>"   # seed 是原始文本，extra 是 hex 解码后的 HMAC key
  fake-net-tcp: "16030100f0..."    # fake_net.tcp，hex；不足 128 字节尾部随机填充

# OneSocks（type: os）
- name: os01
  type: onesocks          # 别名 os
  server: node.example.com
  port: 443
  password: "..."         # 按原始字节使用，即使长得像 hex 也不解码
  cipher: aes-128-ctr     # 支持 128/192/256-CTR，缺省 128
  padding-len: "8-64"     # 8..63 字节随机填充

# Oppa / sslhop
- name: oppa01
  type: oppa              # 别名 sslhop
  server: node.example.com
  port: 443
  password: "32 字节，正好 32，不 hash 不 hex"   # 长度不对直接报错
  udp: true               # 独立 UDP-over-TLS 通道
  # 兼容模式默认不发送 SNI/ALPN 且不校验证书（厂商默认行为）；
  # 填 sni 才发 SNI，再加 verify-cert: true 才做证书链校验。

# LightXtreme 私有 AnyTLS
- name: lx01
  type: anytls
  server: node.example.com
  port: 443
  password: "00112233445566778899aabbccddeeff"   # 32 字符且可 hex 解码时取 16 字节，否则 SHA256
  private-auth: true
  platform-marker: 3

# FastUP（Trojan MPW）
- name: fastup01
  type: trojan
  server: node.example.com
  port: 443
  password: "账号密码"
  mpw: "共享密钥"          # effective = lower_hex(MD5(UTF8(password+mpw)))
```

## 线格式

所有地址都用 **SOCKS5 布局**（类型字节在前、端口大端在后），与 X365/VMess 的 port-first 布局不同，复用会握手失败。

- **Heysocks**：`decoy[128] || H[16] || extra[N] || 0x10 || IV[16] || AES128CTR(addr || payload)`；`H = MD5(seed + "do not hack this protocol please")`，`K = MD5(seed)`。发送方向一条连续 CTR，接收方向首帧扫描 `0x10` 标记（最多允许 10 个额外字节）后建立自己的 CTR。
- **OneSocks**：双向首块 `01 || P || padding[P] || H[16] || 0x10 || IV[16]`；`H = MD5(password + "_onesocks")`（不是 HMAC-MD5），`K` 为 MD5 链 `Di = MD5(D(i-1) || password)`。服务端块延后到首次 Read 才读，避免双方互相等待。
- **Oppa**：`AUTH_RAW32 || 0x01 || SOCKS_ADDR`；UDP 通道 `AUTH_RAW32 || 0x02`，帧 `len_BE16 || SOCKS_ADDR(channel) || SOCKS_ADDR(dest) || payload`，body ≤ 2048。
- **LightXtreme**：仅替换 TLS 连接最前面 32 字节，其余仍是标准 AnyTLS 帧。`AUTH = p[16] || (p XOR stamp)`，`stamp = BE64(t0*10+marker) || BE64(t1)`，`t0` 为进程首次生成时刻。
- **FastUP**：派生密码后完全交给标准 Trojan（SHA224 认证不变）。

## 未实现（显式报错，不静默丢弃）

- Heysocks / OneSocks 的 UDP。
- X365 相关的 Multipath、以及规范里的旧 X365 帧（本仓库已有的 x365 实现不动）。
- AnyTLS + XHTTP 载体组合。

## 测试

```bash
go test ./transport/lightxtreme/ ./transport/onesocks/ ./transport/oppa/ ./transport/xstream/ ./adapter/
```

覆盖：Auth 时间戳向量、MD5 链与 H、首块字节布局（含 IV offset）、跨 Write 的 CTR 连续、假服务端双向握手、Oppa 请求/帧编解码与超长拒绝、配置解析建出适配器、坏配置报错。

## 实测记录（真实节点）

### FastUP Trojan MPW — 通过

节点：`bgp.secure-dedicated-line.com:45788`，`password: 70c8…eb9e`，`mpw: nya20241209`，`sni: www.iqiyi.com`，`smux: {enabled: true, protocol: h2mux}`。

| 配置 | 结果 |
|---|---|
| mpw + smux h2mux | **204**，出口 `157.20.135.8` |
| 去掉 mpw，其余不变 | 失败（握手后无响应） |
| mpw 但去掉 smux | 失败 |

结论：`lower_hex(MD5(password+mpw))` 派生是服务端强制的，实现正确；另外这些节点**必须**走 `smux: h2mux`，只配 trojan+mpw 不够。

### 闪连（anytls 私有认证）— 解析通过，链路未通

- 订阅 165 个 anytls 全部解析成功，`private_auth` / `platform_marker` 下划线字段正确映射。
- 159 个节点靠 `dialer-proxy → detour`，detour 的两个入口：D3 的域名被厂商 DNS 黑洞（`tx01.swdzzl.com → 127.0.0.2`，公网即如此），C1 是 **anytls + transport: xhttp(stream-up, obfs_key, download)**。
- 载体层已打通到 HTTP：`POST https://ap.aiuv.online/rpcv2/ -> 200 OK text/event-stream`，下载通道 `GET https://apac.aiuv.online/rpcv2/<hex> -> 200 OK`。
- AnyTLS 会话层未通（`io: read/write on closed pipe`），且**关掉私有认证的标准 AnyTLS 同样失败** —— 卡点是载体内的 AnyTLS 帧序/参数，不是 LightXtreme 认证。
