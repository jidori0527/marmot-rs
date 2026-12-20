# yamabiko-rs — tsubasa 协议的 Rust 重写

用户自用 Android 客户端（yamabiko-android）的 Rust 重写工程，目标是取代
Flutter + Kotlin + Go 的现有栈。分阶段推进，每个里程碑可验证：

- **M1 协议核心**（进行中）
  - [x] 会话层：Argon2id PSK、X25519 握手（initiator + responder）、HKDF 密钥派生、AES-256-GCM 数据包、RFC 6479 重放窗口（8128）
    —— `crates/tsubasa-core/src/crypto.rs`，5 个单测
  - [x] 帧编码/解码：DATA/FRAG/KEEPALIVE/PROBE/PROBEREQ/SHAPECFG/FEC*/ACK/STATUS/NACK/KEM/STREAM/PORTS
    —— `crates/tsubasa-core/src/frame.rs`
  - [x] CLI 探针 `tsubasa-cli`：握手 → DATA 帧 → ICMP echo（已对 Go 版 tsubasa-tun 服务端打通，3/3 回包）
  - [x] PQ 混合握手：ML-KEM-768 + X25519 一轮完成（`hybrid.rs`，含 Rust 版 responder）
  - [x] QUIC look：Chrome ClientHello 模板、QUIC Initial 飞行（chaff 帧）、握手包、短头数据包整形（`mimic/`）
        —— 已连生产节点实测：look 握手成功、3/3 ICMP（10.9.0.1 与 1.1.1.1 都通，8.7–9 ms）
  - [x] FEC 帧解码（FecData 内层解包；repair 忽略 / 未做恢复）
  - [ ] FEC 恢复（GF(256) 条纹、repair、NACK/HARQ）
  - [~] STREAM 流层（`stream/`）：wire 帧编解码、rangeset、bytequeue、tally/arrivals、bbr 拥塞控制、fec(GF(256) Block/Rebuild，与 Go 向量一致) 已移植并有测试；
        待移植 stripe 状态机 / stream / conn 主循环（含 datagram, resume）
  - [ ] 多路径（paths / PORTS / 端口跳跃）
- **M2 Android**：Kotlin VpnService 薄壳 + JNI 接 Rust core
- **M3 UI**：Rust UI 对标 2.9.12 的 Flutter 界面（仪表盘、流量、节点、设置、分流、设计参数、玻璃）

## 构建 / 测试

```sh
export RUSTUP_HOME=/opt/data/.rustup CARGO_HOME=/opt/data/.cargo
cargo test --release
cargo build --release
```

对生产节点（QUIC look，本机 host 网络）：

```sh
./target/release/tsubasa-cli --server 127.0.0.1:15300 --look quic --look-name www.cloudflare.com --target 1.1.1.1 --source 10.9.0.2 --count 3
```

对测试服务端（无 look）：

```sh
# 服务端（容器，tsub9 避免和线上 yamabiko-node 的 tsub0 冲突）
docker run -d --name tsubasa-test --privileged --network host \
  -e TSUBASA_PASSWORD=... \
  -e TSUBASA_FLAGS="-mode server -listen 127.0.0.1:25300 -tun-addr 10.9.1.1/24 -multi -tun tsub9 -streams" \
  yamabiko-node:1.2.1-idle-quiesce-rc3.1

./target/release/tsubasa-cli --server 127.0.0.1:25300 --password ... --count 3
```
