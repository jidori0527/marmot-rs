# 功能对照：trial 2.9.12 → yamabiko-rs 0.2.0

对照基准是 trial（`mobile/trial`，Flutter + Go 内核）的页面与设置项。状态：

- ✅ 已重写并有实机验证
- ⚠️ 部分实现（差异写在各行备注里）
- ❌ 未做（大多数卡在 Rust 核心还缺的能力上，见「核心缺项」）

## 仪表盘（run_page）

| 功能 | 状态 | 备注 |
|---|---|---|
| 状态卡片：状态 pill / 旗帜+主机 / 质量 chip / 圆形开关 / 运行时长 / 节点 | ✅ | 质量来自流层 RTT（≤80 优秀 / ≤150 良好 / ≤250 普通 / 更差） |
| 切换节点时的「正在切换到…」banner | ❌ | 核心不支持热切换；改节点后需断开重连 |
| 发现新版本 banner（点击更新） | ❌ | 检查更新在设置页；没有应用内下载/安装 |
| 无节点卡片 | ✅ | 点卡片跳到代理 tab |
| 错误卡片 + 查看核心日志 | ✅ | |
| 网络速度卡片（↑/↓ 速率、累计、60 s 折线） | ✅ | 来自 TUN 字节计数，0.5 s 采样 |
| 节点测速卡片（经隧道下载 10 MB、首字节 ms） | ✅ | Rust `fetch.rs`：`Conn.open` → HTTP/1.1 GET `http://speed.cloudflare.com/__down?bytes=10MiB`（无 TLS，走 80），TTFB 自 dial 起算，速率 = 字节×8 / 总时长 |
| 出站模式卡片（规则模式 / 全局模式） | ✅ | `_OutboundCard` + `SplitControl`；切换 → `setSplit` 存盘 → 已连接时 `restart()`（断开再连，同一 VPN 权限） |
| 配置卡片（节点名、地址、已激活） | ❌ | 未放；主机/节点名已在状态卡片 |
| 链路详情折叠行（summary、展开） | ✅ | summary = `<rtt> ms · 质量 X` |
| 链路详情 · 4 格（当前延迟 / 传输通道 / 累计下行 / 累计上行） | ✅ | 传输通道固定 `UDP+BBR`，没有 PMTU 数 |
| 抗丢包成效（公网丢包 / FEC 补回 / 应用层残余 / 等级+分数+抖动） | ✅ | 用核心 `loss` / `rebuilt` / `sent_packets` / `lost` / `srtt` / `min_rtt` 计算；核心没有按跳的丢包，也没有 delivered 包计数（以 `sent−lost` 近似），数值与 trial 不会逐位相同 |
| 多路径轨道卡片 | ⚠️ | v0.2.3：链路详情内恢复「多路径轨道」卡 — 轨道 1 的实时 RTT/丢包条与 1/1 条活跃取自 stats（真实单路径数据）；节点 paths>1 时附注「核心当前单路径」；真正多路径未做 |

## 流量页

| 功能 | 状态 | 备注 |
|---|---|---|
| 本次会话：字节（TUN 入/出）、实时速度折线、去向构成（STREAM / 裸 IP DATA / TUN 包 / TCP 流 / IPv6 跳过） | ✅ | `traffic_page.dart`（trial 没有这一页，是 Rust 版的会话视图） |
| 今日 / 近 7 天 / 近 30 天 账本、流量分布（代理/直连）、时段分布、按天 | ❌ | 核心没有流量账本 / 直连分类 |
| 域名排行 / 应用排行 / 直连候选 / 直连节省 | ❌ | 同上；也没有按域名的流量统计 |

## 分流（split_page）与通道

| 功能 | 状态 | 备注 |
|---|---|---|
| 规则模式 / 全局模式出站 | ⚠️ | v0.2.2 起规则模式 = 国内 IPv4（chnroute）直连、其余走隧道（Rust `direct.rs` 本机直拨 `TcpStream`，`netstack` 按流选流/直拨）；全局模式 = 全部走隧道。切换需重连（自动）。域名规则 / DNS 判定未做 |
| 域名规则（后缀/精确/关键词 → 直连/隧道/拦截） | ❌ | |
| 通道路由（通道→节点）、新建/删除通道 | ❌ | |
| 规则包（7 个列表）与更新、国内网段（chnroute） | ⚠️ | chnroute 已内置（`tsubasa-core/src/chnroute.txt`，Loyalsoldier geoip cn，2026-12-17，4139 条，二分查找）；规则包未做 |
| 最近判定 / 域名查询（查这个域名走哪条路） | ❌ | |
| 实时连接列表 | ❌ | |
| 按应用代理（不启用 / 仅选中 / 排除选中，搜索、清空） | ✅ | Kotlin VpnService `addAllowedApplication` / `addDisallowedApplication`；改动重连后生效 |

## 节点

| 功能 | 状态 | 备注 |
|---|---|---|
| 列表（旗帜、名称、标签、地址、选中、搜索） | ✅ | 标签固定「Chrome 握手」（核心固定 QUIC look） |
| 左滑删除 / 复制 tsubasa:// 链接 / 编辑入口 | ✅ | `toLink()` 还原 `tsubasa://密钥@主机:端口?sni=#名称` |
| 延迟探测（TCP 连接 ms 徽标） | ❌ | 节点只监听 UDP（QUIC look），TCP 探测只会超时；需要核心做协议级探测 |
| 添加菜单：导入链接 / 订阅链接 / 手动添加 | ✅ | |
| 导入页（tsubasa:// 解析、剪贴板粘贴、备注、host:port 预填） | ⚠️ | v0.2.3：解析 `密钥@主机:端口`、`sni`、`hop`、`paths`、`transport`、`obfs`/`obfsPrefix`、`fec`、`tun`/`tunAddr`、`look`、`#名称`；toLink 反向写出（非默认值才写） |
| 订阅页（直接或 base64 的 tsubasa:// 列表、替换上次订阅节点、保留手添节点） | ✅ | 已用线上链接实测 |
| 节点编辑（tunAddr / mtu / obfs / obfsPrefix / paths / transport / hop / hopInterval / fec / sni / look） | ⚠️ | v0.2.3：恢复折叠「高级网络选项」—— 握手伪装（关闭/Chrome）/ 伪装协议（QUIC/TLS/关闭，look 关时）/ 传输策略（自动/UDP/TCP）/ 多路径并发 1..8 / 端口跳跃 / TLS 域名 (SNI) / 内网地址。核心生效：SNI、端口跳跃（每次连接在范围里随机选端口）、内网地址（VpnService addAddress + netstack 本地地址，nativeStart 新参）；look / obfs / transport / paths / fec 随节点保存。mtu / hopInterval 仍无界面 |

## 设置 / 诊断 / 设计

| 功能 | 状态 | 备注 |
|---|---|---|
| 外观与主题（自动/浅色/深色、7 调色板横排） | ✅ | |
| 分流规则入口 | ⚠️ | 设置 → 分流 → `split_page.dart`：出站模式、国内直连（网段日期/条数、本次直连条数、直连流量）；域名规则/通道/连接列表未做 |
| 分应用代理入口 | ✅ | |
| 流量 · IP 归属查询（ip-api.com） | ❌ | 未做 |
| 运行诊断 · 诊断日志（核心环形日志、刷新、等宽可选文本） | ✅ | Rust 侧 400 行环形缓冲，JNI `nativeLogs` |
| 设计 · 设计参数（圆角/间距/字号/玻璃/模糊/阴影/恢复默认） | ✅ | 沿用 trial 设计页 |
| 版本与更新 · 检查更新（GitHub Releases） | ⚠️ | 只检查 + 打开发布页；没有应用内下载/安装 |
| 页脚版本 | ✅ | `Yamabiko Rust 0.2.0 · 核心 crates/tsubasa-core` |

## 核心缺项（挡住上面 ❌ 的能力）

- 多路径（PORTS / 端口跳跃 / pathSet / 轨道评估）—— M1 未做
- 分流（chnroute 国内网段、域名规则、探测、通道、规则包、拦截）
- 流量账本（按天/小时/域名/应用统计、直连/代理分类）
- 逐跳丢包（hops）与 delivered 包计数
- IPv6（仍跳过，与服务端 IPv4-only TUN 一致）
- 节点热切换（不断线切换节点）
- 应用内更新下载/安装

## 0.2.3 新增

- 仪表盘「链路详情」恢复 `_TracksCard`（多路径轨道）：轨道 1 活跃 + 延迟条 + RTT + 丢包（stats.hasLink 时）；未连接显示提示；节点 paths>1 附注核心单路径
- 节点编辑恢复「高级网络选项」折叠面板（节点名称/服务器地址/连接密钥命名对齐 trial）：握手伪装、伪装协议、传输策略、多路径并发 step、端口跳跃、TLS 域名 (SNI)、内网地址
- `NodeConfig` 增字段 `tunAddr/obfs/obfsPrefix/paths/transport/hop/fec/look`（JSON、tsubasa:// 链接往返）；`hopRange` / `serverAt`
- 连接时端口跳跃：hop 有效则每次连接在 [lo,hi] 随机选端口；内网地址走 `startVpn(tunAddr)` → VpnService `addAddress(a.b.c.d/len)` → JNI `nativeStart(..., tun_addr)` → `NetStack::new(local)`（默认 10.9.0.2/24，日志 `tun addr: …`）
- 实测新节点（tsubasa-tun 300.05、新密钥）：节点初始 10.9.0.0/24 与同机另一条 TUN 的 10.9.0.0/30 冲突导致隧道下行全丢（recv=0）；改为节点侧 `-tun-addr 10.9.2.1/24`、客户端内网地址 10.9.2.2/24 后正常：example.com 载入、百度 direct=9、sfx=48/sfrx=58、recv=90，端口跳跃经 15000-15999 生效
- 已知未生效（仅保存）：握手伪装/伪装协议/传输策略/多路径并发/FEC 开关（核心固定 Chrome QUIC look、UDP、单路径）

## 0.2.2 新增

- 分流 v0.1（IP 级）：`chnroute.rs`（内嵌 4139 条国内 CIDR，`contains` 二分）、`direct.rs`（本机 `TcpStream` 直拨 + 读/写线程 + 通道）、`netstack.rs` `RouteCfg`（规则模式按 dst IP 选直连 / 流）；stats 新增 `direct_flows` / `direct_tx` / `direct_rx`，日志 `stats: … direct=N`
- 仪表盘「出站模式」卡（规则模式 / 全局模式 + 说明），切换后自动重连；设置新增「分流」入口 + 分流页（模式、国内网段 4139 条 · 2026-12-17、本次直连 N 条、直连流量 ↑/↓）
- JNI `nativeStart(..., split)`、`nativeChnrouteInfo()`；通道 `chnrouteInfo`；`AppState.setSplit` 存盘 + `restart()`、`loadChnrouteInfo()`
- 实测（MuMu）：规则模式百度 → `direct=6/9`、直连流量 ↑19.4 KB / ↓106.3 KB；全局模式百度 → `direct=0`、`sfx=171`；分流页/设置入口正常；cargo test 17 通过
- 未做：域名规则（DNS desk / SNI）、探测、通道、规则包、最近判定、实时连接列表

## 0.2.1 新增

- 节点测速：Rust 核心 `fetch.rs`（`FetchJob`/`FetchDrive`，经 `Conn` 流层做一次性 HTTP/1.1 GET）+ JNI `nativeFetch` + MethodChannel `fetch`；App 侧 `AppState.runSpeedTest`；仪表盘 `_SpeedTestCard`（测速 / 重测、`↓ xx Mbps`、`首字节 xx ms · 经隧道下载 10 MB`）
- 实测：10,485,760 字节 3/3 成功，16.9 / 19.2 / 83.5 Mbps，TTFB 252 / 255 / 443 ms
- 踩坑记录：流上 `open` 后立刻带 FIN 写请求，服务器会拒掉流（RESET）；请求写出不带 FIN 即可。`fin_recv` 在 FIN 帧到达即置位（可能还有数据在途），判完成要用 `stream_finished`
- 修：README 链路详情截图上露出的主机地址已打码（删库重建 + 重推 + 重建 Releases）

## 0.2.0 本轮新增

- 仪表盘按 trial 重写：状态卡片（质量 chip）、网络速度双折线、链路详情（延迟/通道/累计 + 抗丢包成效）；移除了「Rust 核心」与实时计数卡
- Rust 核心：流层链路统计（`rtt_us / min_rtt_us / loss_pm / cwnd / sent_pkts / delivered / lost / rebuilt / repaired / repairs / bw / cc`）与日志环形缓冲、JNI `nativeLogs`
- 分应用代理（Kotlin VpnService 允许/排除应用 + 应用列表 MethodChannel + 设置页入口）
- 订阅页、导入页、诊断日志页
- 节点页对齐 trial：标题「代理」、搜索、已保存节点计数、复制链接、左滑删除、添加菜单
- 设置页对齐 trial 的分区（外观与主题 / 分流与代理 / 运行诊断 / 设计 / 版本与更新）
- 底部 tab 文案对齐：仪表盘 / 流量 / 代理 / 设置
