// Yamabiko Rust — 分流 (split routing).
//
// 规则模式: China IPv4 destinations (the embedded chnroute set) are dialled
// directly from this process — outside the tunnel — and everything else rides
// the tunnel's streams. 全局模式: everything rides the tunnel. The core does
// the per-flow decision (netstack route); the app only picks the mode and
// shows the live direct count. Switching reconnects (same VPN permission).

import 'package:flutter/material.dart';

import 'app_state.dart';
import 'glass.dart';
import 'theme.dart';
import 'widgets.dart';

class SplitPage extends StatefulWidget {
  const SplitPage({super.key});

  @override
  State<SplitPage> createState() => _SplitPageState();
}

class _SplitPageState extends State<SplitPage> {
  @override
  void initState() {
    super.initState();
    AppState.instance.loadChnrouteInfo();
  }

  @override
  Widget build(BuildContext context) {
    return LiquidBackdrop(
      child: Scaffold(
        backgroundColor: Colors.transparent,
        appBar: AppBar(
          backgroundColor: Colors.transparent,
          elevation: 0,
          centerTitle: true,
          title: const Text(
            '分流',
            style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
          ),
        ),
        body: LiveBuilder(
          listenable: AppState.instance,
          builder: (context, _) {
            final s = AppState.instance;
            final st = s.stats;
            final directFlows = st?.directFlows ?? 0;
            final directTx = st?.directTx ?? 0;
            final directRx = st?.directRx ?? 0;
            return ListView(
              padding: const EdgeInsets.only(top: 4, bottom: 40),
              children: [
                AppCard(
                  margin: const EdgeInsets.fromLTRB(16, 8, 16, 8),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Icon(
                            Icons.alt_route,
                            size: 18,
                            color: YamabikoColors.muted(context),
                          ),
                          const SizedBox(width: 6),
                          const Text(
                            '出站模式',
                            style: TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 12),
                      SegmentedControl<SplitMode>(
                        values: const [SplitMode.rule, SplitMode.global],
                        labels: const ['规则模式', '全局模式'],
                        value: s.split,
                        onChanged: (m) => s.setSplit(m),
                      ),
                      const SizedBox(height: 10),
                      Text(
                        s.split == SplitMode.global
                            ? '所有公网流量均经隧道传输'
                            : '国内 IP 直连，其余流量经隧道',
                        style: TextStyle(
                          fontSize: 12,
                          color: YamabikoColors.muted(context),
                        ),
                      ),
                      if (s.isConnected)
                        Padding(
                          padding: const EdgeInsets.only(top: 6),
                          child: Text(
                            '切换模式会在当前节点上重新连接。',
                            style: TextStyle(
                              fontSize: 12,
                              color: YamabikoColors.orange,
                            ),
                          ),
                        ),
                    ],
                  ),
                ),
                AppCard(
                  margin: const EdgeInsets.fromLTRB(16, 8, 16, 8),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const SectionHeader('国内直连'),
                      const SizedBox(height: 10),
                      _KV(
                        label: '国内网段',
                        value: s.chnrouteCount > 0
                            ? '${s.chnrouteCount} 条 · ${s.chnrouteDate}'
                            : '加载中…',
                      ),
                      const SizedBox(height: 8),
                      _KV(label: '本次直连', value: '$directFlows 条'),
                      const SizedBox(height: 8),
                      _KV(
                        label: '直连流量',
                        value:
                            '↑ ${formatBytes(directTx)} / ↓ ${formatBytes(directRx)}',
                      ),
                      const SizedBox(height: 10),
                      Text(
                        '规则模式下，命中这些网段的 TCP 连接由本机直接拨出（不经隧道），'
                        '其余目的地经隧道由出口连接。',
                        style: TextStyle(
                          fontSize: 12,
                          height: 1.5,
                          color: YamabikoColors.muted(context),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}

class _KV extends StatelessWidget {
  final String label;
  final String value;
  const _KV({required this.label, required this.value});

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Text(
          label,
          style: TextStyle(fontSize: 13, color: YamabikoColors.muted(context)),
        ),
        const Spacer(),
        Text(
          value,
          style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
        ),
      ],
    );
  }
}
