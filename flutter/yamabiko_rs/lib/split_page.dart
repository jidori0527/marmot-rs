// Yamabiko Rust — 分流 (split routing).
//
// 规则模式: destinations in the home country's registered IPv4 networks
// (route.domestic — the registries' delegation table, 239 countries /
// 180,509 networks, as yamabiko 300.04 has it) are dialled directly from
// this process — outside the tunnel — and everything else rides the tunnel's
// streams. 全局模式: everything rides the tunnel. IPv6 is tunnel-only
// (route.ipv6): 拦截 keeps it on the phone (the default), 经隧道 carries it
// when the node's 内网地址 names an IPv6 address. The core makes the per-flow
// decision; the app picks the modes and shows the live direct count.
// Switching reconnects (same VPN permission).

import 'package:flutter/material.dart';

import 'app_state.dart';
import 'country_page.dart';
import 'geo.dart';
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
    AppState.instance.loadDomesticInfo();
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
                            : (s.domestic == 'none'
                                  ? '未设家乡国家：全部流量经隧道'
                                  : '${countryNameZh(s.domestic)}登记网段直连，其余流量经隧道'),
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
                      GestureDetector(
                        behavior: HitTestBehavior.opaque,
                        onTap: () => Navigator.of(context).push(
                          MaterialPageRoute(
                            builder: (_) => const CountryPage(),
                          ),
                        ),
                        child: Row(
                          children: [
                            Icon(
                              Icons.public,
                              size: 18,
                              color: YamabikoColors.muted(context),
                            ),
                            const SizedBox(width: 6),
                            const Text(
                              '家乡国家',
                              style: TextStyle(
                                fontSize: 15,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const Spacer(),
                            Text(
                              s.domestic == 'none'
                                  ? '不设'
                                  : '${flagOfCode(s.domestic)} ${countryNameZh(s.domestic)}',
                              style: const TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(width: 2),
                            Icon(
                              Icons.chevron_right,
                              size: 20,
                              color: YamabikoColors.muted(context),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(height: 10),
                      Text(
                        s.domestic == 'none'
                            ? '未设直连国家：规则模式下也不走直连，全部经隧道。'
                            : '按登记表：${s.domestic.toUpperCase()} 的 ${s.domesticCount > 0 ? '${s.domesticCount} 条' : '…'} IPv4 网段直连。登记说的是网络归谁，不是主机在哪。',
                        style: TextStyle(
                          fontSize: 12,
                          height: 1.5,
                          color: YamabikoColors.muted(context),
                        ),
                      ),
                      if (s.isConnected && s.split == SplitMode.rule)
                        Padding(
                          padding: const EdgeInsets.only(top: 6),
                          child: Text(
                            '更换会在当前节点上重新连接。',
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
                      Row(
                        children: [
                          Icon(
                            Icons.language,
                            size: 18,
                            color: YamabikoColors.muted(context),
                          ),
                          const SizedBox(width: 6),
                          const Text(
                            'IPv6',
                            style: TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 12),
                      SegmentedControl<String>(
                        values: const ['block', 'tunnel'],
                        labels: const ['拦截', '经隧道'],
                        value: s.ipv6Mode,
                        onChanged: (m) => s.setIpv6Mode(m),
                      ),
                      const SizedBox(height: 10),
                      Text(
                        '拦截（默认）：IPv6 不进隧道。经隧道（route.ipv6 = '
                        'tunnel）：节点「内网地址」带 IPv6 才生效，留空自动加 '
                        'fd09::2/64；出口与节点须有 IPv6。',
                        style: TextStyle(
                          fontSize: 12,
                          height: 1.5,
                          color: YamabikoColors.muted(context),
                        ),
                      ),
                      if (s.isConnected)
                        Padding(
                          padding: const EdgeInsets.only(top: 6),
                          child: Text(
                            '切换会在当前节点上重新连接。',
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
                      const SectionHeader('直连'),
                      const SizedBox(height: 10),
                      _KV(
                        label: '直连网段',
                        value: s.domestic == 'none'
                            ? '不设'
                            : '${s.domestic.toUpperCase()} · ${s.domesticCount > 0 ? '${s.domesticCount} 条' : '…'}',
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
                        '规则模式下，命中家乡国家登记网段的 TCP 连接由本机直接拨出（不经隧道），'
                        '其余目的地经隧道由出口连接。IPv6 只有经隧道或拦截，不走直连。',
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
