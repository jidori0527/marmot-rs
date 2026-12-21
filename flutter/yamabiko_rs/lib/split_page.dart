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

import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';

import 'app_state.dart';
import 'custom_rule_sets_page.dart';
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
  final _tryCtrl = TextEditingController();
  final _dohCtrl = TextEditingController();
  String _tryResult = '';
  bool _trying = false;
  String _dohResult = '';
  bool _dohBusy = false;

  @override
  void dispose() {
    _tryCtrl.dispose();
    _dohCtrl.dispose();
    super.dispose();
  }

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
                ListTile(
                  leading: const Icon(Icons.link),
                  title: const Text('自定义规则集'),
                  subtitle: Text(
                    s.customSets.files.isEmpty
                        ? '从 URL 下载域名 / IP 规则集，走直连或隧道'
                        : '${s.customSets.files.length} 个规则集 · '
                              '${s.customSets.totalRules} 条',
                  ),
                  onTap: () => Navigator.of(context).push(
                    MaterialPageRoute<void>(
                      builder: (_) => CustomRuleSetsPage(store: s.customSets),
                    ),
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
                            Icons.inventory_2_outlined,
                            size: 18,
                            color: YamabikoColors.muted(context),
                          ),
                          const SizedBox(width: 6),
                          const Text(
                            '规则包',
                            style: TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          const Spacer(),
                          TextButton(
                            onPressed: s.rulesPackBusy ? null : _refreshPack,
                            style: TextButton.styleFrom(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 10,
                              ),
                              minimumSize: const Size(0, 34),
                              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                            ),
                            child: Text(s.rulesPackBusy ? '更新中…' : '更新'),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text(
                        s.rulesPackVersion.isEmpty
                            ? '未下载规则包。规则包来自 dl.1122275.xyz/rules 的十份列表（gfw、proxy、direct、reject …），按域名后缀 / 精确匹配。'
                            : '版本 ${s.rulesPackVersion} · ${s.rulesPackTotal} 条（${s.rulesPackCounts.length} 份列表）',
                        style: TextStyle(
                          fontSize: 12,
                          height: 1.5,
                          color: YamabikoColors.muted(context),
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        '连接时由核心按规则包 + 上方手动规则优先判定，再落到家乡国家网段。',
                        style: TextStyle(
                          fontSize: 12,
                          height: 1.5,
                          color: YamabikoColors.muted(context),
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
                            Icons.rule,
                            size: 18,
                            color: YamabikoColors.muted(context),
                          ),
                          const SizedBox(width: 6),
                          Text(
                            '域名规则（${s.nameRules.length}）',
                            style: const TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          const Spacer(),
                          TextButton.icon(
                            onPressed: () => _editRule(null),
                            icon: const Icon(Icons.add, size: 16),
                            label: const Text('添加'),
                            style: TextButton.styleFrom(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 10,
                              ),
                              minimumSize: const Size(0, 34),
                              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                            ),
                          ),
                        ],
                      ),
                      if (s.nameRules.isEmpty)
                        Padding(
                          padding: const EdgeInsets.only(top: 6, bottom: 4),
                          child: Text(
                            '还没有规则。显式规则优先于家乡国家网段；后缀 example.com 命中它的所有子域名，'
                            '网段写 1.2.3.0/24。首次连接后按首包 TLS SNI / HTTP Host 判定。',
                            style: TextStyle(
                              fontSize: 12,
                              height: 1.5,
                              color: YamabikoColors.muted(context),
                            ),
                          ),
                        )
                      else
                        for (var i = 0; i < s.nameRules.length; i++)
                          InkWell(
                            onTap: () => _editRule(i),
                            borderRadius: BorderRadius.circular(8),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(vertical: 9),
                              child: Row(
                                children: [
                                  Container(
                                    padding: const EdgeInsets.symmetric(
                                      horizontal: 7,
                                      vertical: 2,
                                    ),
                                    decoration: BoxDecoration(
                                      color: YamabikoColors.muted(context)
                                          .withValues(alpha: 0.15),
                                      borderRadius: BorderRadius.circular(6),
                                    ),
                                    child: Text(
                                      _ruleKindLabel(s.nameRules[i].kind),
                                      style: const TextStyle(fontSize: 11),
                                    ),
                                  ),
                                  const SizedBox(width: 8),
                                  Expanded(
                                    child: Text(
                                      s.nameRules[i].value,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 13,
                                        fontWeight: FontWeight.w500,
                                      ),
                                    ),
                                  ),
                                  const SizedBox(width: 8),
                                  Text(
                                    _verdictLabel(s.nameRules[i].verdict),
                                    style: TextStyle(
                                      fontSize: 12,
                                      fontWeight: FontWeight.w600,
                                      color: _verdictColor(
                                        context,
                                        s.nameRules[i].verdict,
                                      ),
                                    ),
                                  ),
                                  IconButton(
                                    icon: const Icon(Icons.close, size: 16),
                                    color: YamabikoColors.muted(context),
                                    padding: EdgeInsets.zero,
                                    constraints: const BoxConstraints(
                                      minWidth: 32,
                                      minHeight: 32,
                                    ),
                                    onPressed: () {
                                      final list = List<NameRule>.from(
                                        s.nameRules,
                                      )..removeAt(i);
                                      s.setNameRules(list);
                                    },
                                  ),
                                ],
                              ),
                            ),
                          ),
                      if (s.isConnected && s.nameRules.isNotEmpty)
                        Padding(
                          padding: const EdgeInsets.only(top: 4),
                          child: Text(
                            '改规则会在当前节点上重新连接。',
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
                            Icons.travel_explore,
                            size: 18,
                            color: YamabikoColors.muted(context),
                          ),
                          const SizedBox(width: 6),
                          const Text(
                            '域名查询',
                            style: TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 10),
                      Row(
                        children: [
                          Expanded(
                            child: TextField(
                              controller: _tryCtrl,
                              autocorrect: false,
                              enableSuggestions: false,
                              decoration: const InputDecoration(
                                hintText: 'example.com',
                                border: OutlineInputBorder(),
                                isDense: true,
                              ),
                              onSubmitted: (_) => _tryName(),
                            ),
                          ),
                          const SizedBox(width: 8),
                          FilledButton(
                            onPressed: _trying ? null : _tryName,
                            child: Text(_trying ? '…' : '查询'),
                          ),
                        ],
                      ),
                      if (_tryResult.isNotEmpty)
                        Padding(
                          padding: const EdgeInsets.only(top: 8),
                          child: Text(
                            _tryResult,
                            style: const TextStyle(fontSize: 12),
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
                            Icons.dns_outlined,
                            size: 18,
                            color: YamabikoColors.muted(context),
                          ),
                          const SizedBox(width: 6),
                          const Text(
                            'DoH 解析',
                            style: TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 4),
                      Text(
                        '用 DNS over HTTPS 查询 A / AAAA，并同时看域名规则判定；DNSPod DoH 优先，阿里 DoH 回退。',
                        style: TextStyle(
                          fontSize: 11,
                          height: 1.45,
                          color: YamabikoColors.muted(context),
                        ),
                      ),
                      const SizedBox(height: 10),
                      Row(
                        children: [
                          Expanded(
                            child: TextField(
                              controller: _dohCtrl,
                              autocorrect: false,
                              enableSuggestions: false,
                              decoration: const InputDecoration(
                                hintText: 'example.com',
                                border: OutlineInputBorder(),
                                isDense: true,
                              ),
                              onSubmitted: (_) => _resolveDoh(),
                            ),
                          ),
                          const SizedBox(width: 8),
                          FilledButton(
                            onPressed: _dohBusy ? null : _resolveDoh,
                            child: Text(_dohBusy ? '…' : '解析'),
                          ),
                        ],
                      ),
                      if (_dohResult.isNotEmpty)
                        Padding(
                          padding: const EdgeInsets.only(top: 8),
                          child: SelectableText(
                            _dohResult,
                            style: const TextStyle(fontSize: 12, height: 1.45),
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
                AppCard(
                  margin: const EdgeInsets.fromLTRB(16, 8, 16, 8),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const SectionHeader('最近判定'),
                      const SizedBox(height: 8),
                      if (s.recentDecisions.isEmpty)
                        Text(
                          '暂无（连接后按域名 / 地址的判定会记在这里）',
                          style: TextStyle(
                            fontSize: 12,
                            color: YamabikoColors.muted(context),
                          ),
                        )
                      else
                        for (final d in s.recentDecisions.take(8))
                          Padding(
                            padding: const EdgeInsets.only(bottom: 6),
                            child: Row(
                              children: [
                                Expanded(
                                  child: Text(
                                    (d['host'] as String? ?? '').isNotEmpty
                                        ? '${d['host']} · ${d['target']}'
                                        : '${d['target']}',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(fontSize: 12),
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Text(
                                  _routeLabel(d['route'] as String? ?? ''),
                                  style: TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w600,
                                    color: switch (d['route']) {
                                      'direct' => YamabikoColors.green,
                                      'block' => YamabikoColors.orange,
                                      _ => YamabikoColors.muted(context),
                                    },
                                  ),
                                ),
                                const SizedBox(width: 6),
                                Text(
                                  '${d['age'] ?? 0}s',
                                  style: TextStyle(
                                    fontSize: 11,
                                    color: YamabikoColors.muted(context),
                                  ),
                                ),
                              ],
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
                      const SectionHeader('实时连接'),
                      const SizedBox(height: 8),
                      if (s.liveFlows.isEmpty)
                        Text(
                          '当前没有 TCP 连接',
                          style: TextStyle(
                            fontSize: 12,
                            color: YamabikoColors.muted(context),
                          ),
                        )
                      else
                        for (final f in s.liveFlows.take(10))
                          Padding(
                            padding: const EdgeInsets.only(bottom: 6),
                            child: Row(
                              children: [
                                Expanded(
                                  child: Text(
                                    (f['host'] as String? ?? '').isNotEmpty
                                        ? '${f['host']} · ${f['target']}'
                                        : '${f['target']}',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(fontSize: 12),
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Text(
                                  _routeLabel(f['route'] as String? ?? ''),
                                  style: TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w600,
                                    color: switch (f['route']) {
                                      'direct' => YamabikoColors.green,
                                      'block' => YamabikoColors.orange,
                                      _ => YamabikoColors.muted(context),
                                    },
                                  ),
                                ),
                                const SizedBox(width: 6),
                                Text(
                                  '↑${_shortBytes(f['tx'])} ↓${_shortBytes(f['rx'])}',
                                  style: TextStyle(
                                    fontSize: 11,
                                    color: YamabikoColors.muted(context),
                                  ),
                                ),
                              ],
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
                      const SectionHeader('本次按域名流量'),
                      const SizedBox(height: 8),
                      if (s.hostBytes.isEmpty)
                        Text(
                          '连接后按域名汇总收发字节',
                          style: TextStyle(
                            fontSize: 12,
                            color: YamabikoColors.muted(context),
                          ),
                        )
                      else
                        for (final h in s.hostBytes.take(8))
                          Padding(
                            padding: const EdgeInsets.only(bottom: 6),
                            child: Row(
                              children: [
                                Expanded(
                                  child: Text(
                                    '${h['host']}',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(fontSize: 12),
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Text(
                                  '↑${_shortBytes(h['tx'])} ↓${_shortBytes(h['rx'])}',
                                  style: TextStyle(
                                    fontSize: 11,
                                    color: YamabikoColors.muted(context),
                                  ),
                                ),
                              ],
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

  Future<void> _tryName() async {
    final h = _tryCtrl.text.trim();
    if (h.isEmpty) return;
    setState(() {
      _trying = true;
      _tryResult = '';
    });
    final v = await AppState.instance.tryNameRule(h);
    if (!mounted) return;
    final label = switch (v) {
      'direct' => '直连（命中规则）',
      'proxy' => '隧道（命中规则）',
      'block' => '拦截（命中规则）',
      _ => '未命中域名规则（按地址 / 家乡国家网段判定）',
    };
    setState(() {
      _trying = false;
      _tryResult = '$h → $label';
    });
  }

  Future<void> _resolveDoh() async {
    final name = _dohCtrl.text.trim();
    if (name.isEmpty) return;
    setState(() {
      _dohBusy = true;
      _dohResult = '';
    });
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 4)
      ..userAgent = 'yamabiko-rs';
    Future<List<String>> ask(String type) async {
      for (final base in const [
        'https://doh.pub/dns-query',
        'https://dns.alidns.com/resolve',
      ]) {
        try {
          final uri = Uri.parse(base)
              .replace(queryParameters: {'name': name, 'type': type});
          final req = await client
              .getUrl(uri)
              .timeout(const Duration(seconds: 5));
          req.headers.set(HttpHeaders.acceptHeader, 'application/dns-json');
          final resp = await req.close().timeout(const Duration(seconds: 6));
          if (resp.statusCode != 200) {
            await resp.drain<void>();
            continue;
          }
          final text = await resp
              .transform(utf8.decoder)
              .join()
              .timeout(const Duration(seconds: 6));
          final j = jsonDecode(text);
          if (j is! Map || j['Status'] != 0) continue;
          final ans = j['Answer'];
          if (ans is! List) continue;
          final ips = <String>[];
          for (final a in ans) {
            if (a is Map && a['data'] is String) ips.add('${a['data']}');
          }
          if (ips.isNotEmpty) return ips;
        } catch (_) {
          // Try the next resolver.
        }
      }
      return const [];
    }

    try {
      final results = await Future.wait([ask('A'), ask('AAAA')]);
      final a = results[0];
      final aaaa = results[1];
      final verdict = await AppState.instance.tryNameRule(name);
      final route = switch (verdict) {
        'direct' => '规则：直连',
        'proxy' => '规则：隧道',
        'block' => '规则：拦截',
        _ => '规则未命中（按地址判定）',
      };
      final lines = <String>['$name · $route'];
      if (a.isNotEmpty) lines.add('A  ${a.join(', ')}');
      if (aaaa.isNotEmpty) lines.add('AAAA  ${aaaa.join(', ')}');
      if (a.isEmpty && aaaa.isEmpty) lines.add('无解析结果（DoH 超时或被网络拦截）');
      if (!mounted) return;
      setState(() {
        _dohBusy = false;
        _dohResult = lines.join('\n');
      });
    } finally {
      client.close(force: true);
      if (mounted && _dohBusy) {
        setState(() => _dohBusy = false);
      }
    }
  }

  Future<void> _refreshPack() async {
    final s = AppState.instance;
    final err = await s.refreshRulesPack();
    if (!mounted) return;
    final msg = err.isNotEmpty
        ? '规则包更新失败：$err'
        : '规则包已更新（${s.rulesPackVersion.isEmpty ? '—' : s.rulesPackVersion} · ${s.rulesPackTotal} 条）';
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  static String _ruleKindLabel(String k) => switch (k) {
    'suffix' => '后缀',
    'exact' => '精确',
    'keyword' => '关键词',
    'cidr' => '网段',
    _ => k,
  };

  static String _verdictLabel(String v) => switch (v) {
    'direct' => '直连',
    'proxy' => '隧道',
    'block' => '拦截',
    _ => v,
  };

  static Color _verdictColor(BuildContext context, String v) => switch (v) {
    'direct' => YamabikoColors.green,
    'proxy' => YamabikoColors.orange,
    'block' => YamabikoColors.red,
    _ => YamabikoColors.muted(context),
  };

  static bool _validRuleValue(String kind, String value) {
    if (kind != 'cidr') return value.trim().isNotEmpty;
    final m = RegExp(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$')
        .firstMatch(value.trim());
    if (m == null) return false;
    for (var i = 1; i <= 4; i++) {
      if (int.parse(m.group(i)!) > 255) return false;
    }
    return int.parse(m.group(5)!) <= 32;
  }

  Future<void> _editRule(int? index) async {
    final s = AppState.instance;
    var kind = index == null ? 'suffix' : s.nameRules[index].kind;
    var verdict = index == null ? 'proxy' : s.nameRules[index].verdict;
    final valueCtrl = TextEditingController(
      text: index == null ? '' : s.nameRules[index].value,
    );
    String? error;
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocal) => AlertDialog(
          title: Text(index == null ? '添加域名规则' : '编辑域名规则'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SegmentedControl<String>(
                  values: NameRule.kinds,
                  labels: const ['后缀', '精确', '关键词', '网段'],
                  value: kind,
                  onChanged: (v) => setLocal(() => kind = v),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: valueCtrl,
                  autocorrect: false,
                  enableSuggestions: false,
                  decoration: InputDecoration(
                    hintText: kind == 'cidr' ? '1.2.3.0/24' : 'example.com',
                    border: const OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 12),
                DropdownButtonFormField<String>(
                  initialValue: verdict,
                  isExpanded: true,
                  decoration: const InputDecoration(
                    border: OutlineInputBorder(),
                    isDense: true,
                    labelText: '走向',
                  ),
                  items: [
                    for (final v in NameRule.rawVerdicts)
                      DropdownMenuItem(value: v, child: Text(_verdictLabel(v))),
                  ],
                  onChanged: (v) => setLocal(() => verdict = v ?? verdict),
                ),
                if (error != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    error!,
                    style: const TextStyle(
                      fontSize: 12,
                      color: YamabikoColors.red,
                    ),
                  ),
                ],
              ],
            ),
          ),
          actions: [
            if (index != null)
              TextButton(
                onPressed: () {
                  final list = List<NameRule>.from(s.nameRules)
                    ..removeAt(index);
                  Navigator.pop(ctx, false);
                  s.setNameRules(list);
                },
                child: const Text('删除'),
              ),
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () {
                final value = valueCtrl.text.trim().toLowerCase();
                if (!_validRuleValue(kind, value)) {
                  setLocal(
                    () => error = kind == 'cidr'
                        ? '请输入合法的 IPv4 CIDR，例如 1.2.3.0/24'
                        : '请输入域名（后缀 / 精确 / 关键词）',
                  );
                  return;
                }
                Navigator.pop(ctx, true);
              },
              child: const Text('保存'),
            ),
          ],
        ),
      ),
    );
    if (ok == true) {
      final value = valueCtrl.text.trim().toLowerCase();
      final list = List<NameRule>.from(s.nameRules);
      final r = NameRule(kind: kind, value: value, verdict: verdict);
      if (index == null) {
        list.add(r);
      } else {
        list[index] = r;
      }
      await s.setNameRules(list);
    }
    valueCtrl.dispose();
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

String _routeLabel(String route) {
  return switch (route) {
    'direct' => '直连',
    'tunnel' => '隧道',
    'block' => '拦截',
    'pending' => '判定中',
    _ => route,
  };
}

String _shortBytes(dynamic v) {
  final n = (v as num?)?.toDouble() ?? 0;
  if (n >= 1024 * 1024) return '${(n / (1024 * 1024)).toStringAsFixed(1)}M';
  if (n >= 1024) return '${(n / 1024).toStringAsFixed(1)}K';
  return n.toInt().toString();
}
