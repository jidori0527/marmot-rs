# yamabiko-rs — tsubasa 协议的 Rust 重写

自用 Android 客户端（[yamabiko-android](https://github.com/jidori0527/yamabiko-android)）的 Rust 重写工程：会话层、流层、隧道数据面、设备端 TCP 栈（smoltcp）与 Flutter UI 都在这个仓库里。分里程碑推进，每一项都可验证。

安装包见 [Releases](https://github.com/jidori0527/yamabiko-rs/releases)。

## 截图

| 仪表盘 | 流量 |
|---|---|
| ![仪表盘](docs/screens/dashboard.png) | ![流量](docs/screens/traffic.png) |
| **节点** | **设置** |
| ![节点](docs/screens/nodes.png) | ![设置](docs/screens/settings.png) |
| **设计参数** | |
| ![设计参数](docs/screens/design.png) | |

（README 截图里的节点地址已打码。）

## 里程碑

- **M1 协议核心**（进行中）
  - [x] 会话层：Argon2id PSK、X25519 握手（initiator + responder）、HKDF 密钥派生、AES-256-GCM 数据包、RFC 6479 重放窗口（8128）
    —— `crates/tsubasa-core/src/crypto.rs`，5 个单测
  - [x] 帧编码/解码：DATA/FRAG/KEEPALIVE/PROBE/PROBEREQ/SHAPECFG/FEC*/ACK/STATUS/NACK/KEM/STREAM/PORTS
    —— `crates/tsubasa-core/src/frame.rs`
  - [x] CLI 探针 `tsubasa-cli`：握手 → DATA 帧 → ICMP echo（已对 Go 版 tsubasa-tun 服务端打通，3/3 回包）
  - [x] PQ 混合握手：ML-KEM-768 + X25519 一轮完成（`hybrid.rs`，含 Rust 版 responder）
  - [x] QUIC look：Chrome ClientHello 模板、QUIC Initial 飞行（chaff 帧）、握手包、短头数据包整形（`mimic/`）
        —— 已连生产环境实测：look 握手成功、3/3 ICMP（10.9.0.1 与 1.1.1.1 都通，8.7–9 ms）
  - [x] FEC 帧解码（FecData 内层解包；repair 忽略 / 未做恢复）
  - [ ] FEC 恢复（GF(256) 条纹、repair、NACK/HARQ）
  - [x] STREAM 流层（`stream/`，约 5.7k 行 Rust）：wire 帧编解码、rangeset、bytequeue、tally/arrivals、bbr 拥塞控制、GF(256) FEC、stripe 修复调度、stream 收发/流控、conn 主循环、careful resume
        —— 已端到端验证：HTTP GET 200/301；200 KB echo 往返 MATCH（51 ms）；
        经 1/9 丢包 UDP 代理仍 MATCH（repairs 53 sent / rebuilt 15）
  - [ ] 多路径（paths / PORTS / 端口跳跃）
- **M2 Android**（`crates/yamabiko-android` + `android/`）
  - [x] 数据面：`tunnel.rs`（look 握手 + IP-in-DATA + keepalive）、CLI `--tunnel`
  - [x] JNI + VpnService 薄壳（`dev.yamabiko.rust`，AGP 9.3.1 内置 Kotlin）
  - [x] 设备端 TCP 走 stream 层：`netstack.rs`（smoltcp 0.12 AnyIP；按「目标 ip:port」listen）
  - [x] 模拟器实测：Chrome 经隧道加载 example.com；TCP 由 stream 帧承载（`sfx/sfrx > 0`）
- **M3 UI**（`flutter/yamabiko_rs`，Flutter 3.50）
  - [x] 仪表盘：状态、开关、会话、运行时长、Rust 核心实时计数（0.5 s 轮询 `nativeStats`）
  - [x] 流量页：本次会话字节（TUN 入 / 出）、实时速度（0.5 s 采样折线 + 最近 60 秒）、
        去向（流层 STREAM / 裸 IP DATA / TUN 包 / TCP 流 / IPv6 跳过）
  - [x] 节点页：多节点列表、选中、添加 / 编辑 / 删除（SharedPreferences JSON；旧单节点配置自动迁移）
  - [x] 设置：主题 / 调色板、设计参数页（圆角 / 间距 / 字号 / 玻璃材质 / 模糊 / 阴影 / 恢复默认）、
        检查更新（GitHub Releases，经 `openUrl` 走系统浏览器）
  - [x] 模拟器实测：App 里点启动 → look 握手 → Chrome 经隧道加载 example.com / neverssl；
        流量页计数与速度折线跳动；切节点、增删节点、切换玻璃材质与恢复默认均正常
  - [ ] 分流（规则 / 全局 / 按应用）与域名 · 应用排行 —— 核心侧还没有这些统计

## 构建 / 测试

```sh
export RUSTUP_HOME=/opt/data/.rustup CARGO_HOME=/opt/data/.cargo
cargo test --release
cargo build --release
```

对本地服务端（QUIC look，host 网络）：

```sh
./target/release/tsubasa-cli --server 127.0.0.1:15300 --look quic --look-name www.cloudflare.com --target 1.1.1.1 --source 10.9.0.2 --count 3
```

流层测试（`--stream HOST:PORT`，加 `--stream-echo N` 做 N 字节回显校验）：

```sh
./target/release/tsubasa-cli --server 127.0.0.1:15300 --look quic --stream example.com:80
./target/release/tsubasa-cli --server 127.0.0.1:15300 --look quic --stream 172.17.0.1:19998 --stream-echo 200000
```

对测试服务端（无 look）：

```sh
# 服务端（容器；tsub9 避免和默认 tun 冲突）
docker run -d --name tsubasa-test --privileged --network host \
  -e TSUBASA_PASSWORD=... \
  -e TSUBASA_FLAGS="-mode server -listen 127.0.0.1:25300 -tun-addr 10.9.1.1/24 -multi -tun tsub9 -streams" \
  yamabiko-node:1.2.1-idle-quiesce-rc3.1

./target/release/tsubasa-cli --server 127.0.0.1:25300 --password ... --count 3
```

## Android / Flutter 构建

```sh
# 核心库（两个 ABI）
export RUSTUP_HOME=/opt/data/.rustup CARGO_HOME=/opt/data/.cargo
cargo build --release --target aarch64-linux-android -p yamabiko-android
cargo build --release --target x86_64-linux-android -p yamabiko-android
cp target/aarch64-linux-android/release/libyamabiko_android.so \
   flutter/yamabiko_rs/android/app/src/main/jniLibs/arm64-v8a/
cp target/x86_64-linux-android/release/libyamabiko_android.so \
   flutter/yamabiko_rs/android/app/src/main/jniLibs/x86_64/

# Flutter 壳（方法通道 `yamabiko_rs`：startVpn / stopVpn / vpnActive / stats / openUrl）
cd flutter/yamabiko_rs
flutter build apk --release   # → build/app/outputs/flutter-apk/app-release.apk
```

`android/`（仓库根）是 M2 的无 UI 纯 Kotlin 壳，保留作最小复现；日常用的是
`flutter/yamabiko_rs`（同一个 applicationId `dev.yamabiko.rust`，两者互相覆盖安装）。
