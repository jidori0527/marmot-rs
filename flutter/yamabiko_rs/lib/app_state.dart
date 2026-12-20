// Yamabiko Rust — application state.
//
// One ChangeNotifier the UI listens to: preferences (palette, theme), the
// saved nodes and which one is active, the per-app routing choice, and the
// connection — a Kotlin VpnService driving the Rust core
// (crates/yamabiko-android). The counters and the link statistics come from
// the core as one JSON string (RustTunnel.nativeStats).

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' show Random;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

enum SplitMode { rule, global }

final Random _rng = Random();

/// A node the user can connect to: where the server is, the password, the
/// look SNI, plus a label for the list — and the 高级网络选项 of the trial's
/// node form. The Rust core honours sni, hop (a random port of the range per
/// connect) and tunAddr; look / obfs / transport / paths / fec are kept with
/// the node so links round-trip and the form stays complete.
class NodeConfig {
  String id;
  String name;
  String server;
  String password;
  String sni;
  String tunAddr; // 内网地址, '' = 10.9.0.2/24
  bool obfs; // 伪装协议 on (only when look is off)
  String obfsPrefix; // 'none' (QUIC) | 'tls'
  int paths; // 多路径并发 1..8
  String transport; // udp | tcp | auto
  String hop; // 端口跳跃, e.g. 15000-15999
  bool fec;
  String look; // 握手伪装: '' 关 | 'quic' | 'tls'

  NodeConfig({
    required this.id,
    required this.name,
    required this.server,
    required this.password,
    required this.sni,
    this.tunAddr = '',
    this.obfs = true,
    this.obfsPrefix = 'none',
    this.paths = 1,
    this.transport = 'auto',
    this.hop = '',
    this.fec = true,
    this.look = '',
  });

  /// 端口跳跃的闭区间 (low, high)，未设或不合法时为 null。
  (int, int)? get hopRange {
    final m = RegExp(r'^\s*(\d{1,5})\s*-\s*(\d{1,5})\s*$').firstMatch(hop);
    if (m == null) return null;
    final lo = int.parse(m.group(1)!);
    final hi = int.parse(m.group(2)!);
    if (lo < 1 || hi > 65535 || lo >= hi) return null;
    return (lo, hi);
  }

  /// [server] 换端口，主机部分原样保留（含 IPv6 方括号）。
  String serverAt(int port) {
    final i = server.lastIndexOf(':');
    if (i <= 0) return server;
    return '${server.substring(0, i)}:$port';
  }

  static String _normTransport(String? raw) {
    final s = (raw ?? '').toLowerCase().trim();
    return s == 'udp' || s == 'tcp' ? s : 'auto';
  }

  Map<String, dynamic> toJson() => {
    'id': id,
    'name': name,
    'server': server,
    'password': password,
    'sni': sni,
    'tun': tunAddr,
    'obfs': obfs,
    'obfsPrefix': obfsPrefix,
    'paths': paths,
    'transport': transport,
    'hop': hop,
    'fec': fec,
    'look': look,
  };

  static NodeConfig? fromJson(Object? raw) {
    if (raw is! Map) return null;
    final server = (raw['server'] as String?) ?? '';
    if (server.isEmpty) return null;
    final rawSni = (raw['sni'] as String?) ?? '';
    final rawLook = ((raw['look'] as String?) ?? '').toLowerCase();
    final paths = (raw['paths'] as num?)?.toInt() ?? 1;
    return NodeConfig(
      id: (raw['id'] as String?) ?? '',
      name: (raw['name'] as String?) ?? '',
      server: server,
      password: (raw['password'] as String?) ?? '',
      sni: rawSni.isEmpty ? 'www.cloudflare.com' : rawSni,
      tunAddr: ((raw['tun'] as String?) ?? '').trim(),
      obfs: (raw['obfs'] as bool?) ?? true,
      obfsPrefix: (raw['obfsPrefix'] as String?) == 'tls' ? 'tls' : 'none',
      paths: paths.clamp(1, 8),
      transport: _normTransport(raw['transport'] as String?),
      hop: ((raw['hop'] as String?) ?? '').trim(),
      fec: (raw['fec'] as bool?) ?? true,
      look: (rawLook == 'quic' || rawLook == 'tls') ? rawLook : '',
    );
  }

  /// The share link for this node (the reverse of [parseLink]).
  String toLink() {
    final i = server.lastIndexOf(':');
    final host = i > 0
        ? server.substring(0, i).replaceAll('[', '').replaceAll(']', '')
        : server;
    final port = i > 0 ? int.tryParse(server.substring(i + 1)) : null;
    final q = <String, String>{};
    if (look.isNotEmpty) q['look'] = look;
    if (look.isEmpty && obfs) q['obfs'] = obfsPrefix == 'tls' ? 'tls' : 'quic';
    if (paths > 1) q['paths'] = '$paths';
    if (transport != 'auto') q['transport'] = transport;
    if (hop.isNotEmpty) q['hop'] = hop;
    if (!fec) q['fec'] = 'false';
    if (sni.isNotEmpty && sni != 'www.cloudflare.com') q['sni'] = sni;
    if (tunAddr.isNotEmpty) q['tun'] = tunAddr;
    return Uri(
      scheme: 'tsubasa',
      userInfo: Uri.encodeComponent(password),
      host: host,
      port: port,
      queryParameters: q.isEmpty ? null : q,
      fragment: name,
    ).toString();
  }

  /// Parses `tsubasa://密钥@主机:端口?obfs=quic&hop=15000-15999&sni=域名#名称`.
  static NodeConfig? parseLink(String raw, {String id = ''}) {
    final s = raw.trim();
    if (s.isEmpty || !s.toLowerCase().startsWith('tsubasa://')) return null;
    final u = Uri.tryParse(s);
    if (u == null || u.scheme.toLowerCase() != 'tsubasa') return null;
    if (u.host.isEmpty || !u.hasPort) return null;
    var pw = u.userInfo;
    try {
      pw = Uri.decodeComponent(pw);
    } catch (_) {}
    String name;
    try {
      name = Uri.decodeComponent(u.fragment).trim();
    } catch (_) {
      name = u.fragment.trim();
    }
    final host = u.host.contains(':') ? '[${u.host}]' : u.host;
    final q = u.queryParameters;
    final sni = (q['sni'] ?? '').trim();
    final lookRaw = (q['look'] ?? '').toLowerCase();
    final look = (lookRaw == 'quic' || lookRaw == 'tls') ? lookRaw : '';
    final obfsRaw = (q['obfs'] ?? (look.isEmpty ? 'quic' : 'none'))
        .toLowerCase();
    final obfsOn =
        look.isEmpty &&
        !(obfsRaw == 'none' ||
            obfsRaw == 'off' ||
            obfsRaw == 'false' ||
            obfsRaw == '0');
    return NodeConfig(
      id: id,
      name: name.isEmpty ? u.host : name,
      server: '$host:${u.port}',
      password: pw,
      sni: sni.isEmpty ? 'www.cloudflare.com' : sni,
      tunAddr: (q['tun'] ?? q['tunAddr'] ?? '').trim(),
      obfs: obfsOn,
      obfsPrefix: obfsRaw == 'tls' ? 'tls' : 'none',
      paths: (int.tryParse(q['paths'] ?? '') ?? 1).clamp(1, 8),
      transport: _normTransport(q['transport']),
      hop: (q['hop'] ?? '').trim(),
      fec: (q['fec'] ?? 'true').toLowerCase() != 'false',
      look: look,
    );
  }
}

/// One app in the 分应用代理 list.
class AppEntry {
  final String package;
  final String label;
  const AppEntry(this.package, this.label);
}

/// One sample of the native core's counters and link statistics.
class RustStats {
  final bool up;
  final String session;
  final int tunIn;
  final int tunOut;
  final int v6;
  final int tcpIn;
  final int flows;
  final int sfx;
  final int sfrx;
  final int sent;
  final int recv;
  final int txBytes;
  final int rxBytes;
  final int sfxBytes;
  final int sfrxBytes;
  final int rawTxBytes;
  final int rawRxBytes;
  final int rttUs;
  final int minRttUs;
  final int lossPm; // loss × 1000 (0..1000)
  final int cwnd;
  final int sentPkts;
  final int delivered;
  final int lost;
  final int rebuilt;
  final int repaired;
  final int repairs;
  final int bw;
  final String cc;
  final int directFlows;
  final int directTx;
  final int directRx;
  final String err;

  const RustStats({
    required this.up,
    required this.session,
    required this.tunIn,
    required this.tunOut,
    required this.v6,
    required this.tcpIn,
    required this.flows,
    required this.sfx,
    required this.sfrx,
    required this.sent,
    required this.recv,
    required this.txBytes,
    required this.rxBytes,
    required this.sfxBytes,
    required this.sfrxBytes,
    required this.rawTxBytes,
    required this.rawRxBytes,
    required this.rttUs,
    required this.minRttUs,
    required this.lossPm,
    required this.cwnd,
    required this.sentPkts,
    required this.delivered,
    required this.lost,
    required this.rebuilt,
    required this.repaired,
    required this.repairs,
    required this.bw,
    required this.cc,
    required this.directFlows,
    required this.directTx,
    required this.directRx,
    required this.err,
  });

  static RustStats? tryDecode(String raw) {
    if (raw.isEmpty) return null;
    try {
      final m = jsonDecode(raw) as Map<String, dynamic>;
      int n(String k) => (m[k] as num?)?.toInt() ?? 0;
      return RustStats(
        up: m['up'] == true,
        session: (m['session'] as String?) ?? '',
        tunIn: n('tun_in'),
        tunOut: n('tun_out'),
        v6: n('v6'),
        tcpIn: n('tcp_in'),
        flows: n('flows'),
        sfx: n('sfx'),
        sfrx: n('sfrx'),
        sent: n('sent'),
        recv: n('recv'),
        txBytes: n('tx_bytes'),
        rxBytes: n('rx_bytes'),
        sfxBytes: n('sfx_bytes'),
        sfrxBytes: n('sfrx_bytes'),
        rawTxBytes: n('raw_tx_bytes'),
        rawRxBytes: n('raw_rx_bytes'),
        rttUs: n('rtt_us'),
        minRttUs: n('min_rtt_us'),
        lossPm: n('loss_pm'),
        cwnd: n('cwnd'),
        sentPkts: n('sent_pkts'),
        delivered: n('delivered'),
        lost: n('lost'),
        rebuilt: n('rebuilt'),
        repaired: n('repaired'),
        repairs: n('repairs'),
        bw: n('bw'),
        cc: (m['cc'] as String?) ?? '',
        directFlows: n('direct_flows'),
        directTx: n('direct_tx'),
        directRx: n('direct_rx'),
        err: (m['err'] as String?) ?? '',
      );
    } catch (_) {
      return null;
    }
  }

  double get rttMs => rttUs / 1000.0;
  double get minRttMs => minRttUs / 1000.0;
  double get lossPct => lossPm / 10.0;
  int get jitterMs => (rttMs - minRttMs).clamp(0, 99999).round();
  bool get hasLink => rttUs > 0;

  /// 0..100 link-quality score from residual loss and RTT (same curve as the
  /// trial client's dashboard): lower loss and lower RTT score higher.
  int get score {
    if (lossPct <= 0 && rttMs <= 0) return 0;
    final lossPart = (1 - (lossPct / 5.0)).clamp(0.0, 1.0);
    final rttPart = (1 - (rttMs / 400.0)).clamp(0.0, 1.0);
    return ((0.6 * lossPart + 0.4 * rttPart) * 100).clamp(0, 100).round();
  }

  String get grade {
    final s = score;
    if (s >= 90) return 'A';
    if (s >= 80) return 'B';
    if (s >= 70) return 'C';
    if (s >= 60) return 'D';
    return 'E';
  }

  /// The wire protocol and the stream congestion control: UDP carries the
  /// look/stream packets, BBR drives the stream layer.
  String get transportChannel => 'UDP+BBR';
}

class AppState extends ChangeNotifier {
  AppState._();

  static final AppState instance = AppState._();
  static const MethodChannel _ch = MethodChannel('yamabiko_rs');

  String themeMode = 'auto';
  String palette = 'nozomi';
  SplitMode split = SplitMode.rule;
  // 家乡国家 (route.domestic): 'none' or a two-letter code; its registered
  // IPv4 networks go direct in 规则模式.
  String domestic = 'cn';
  int domesticCount = 0;
  List<String> countryCodes = [];
  // IPv6: 'block' (default, stays on the phone) or 'tunnel' (route.ipv6 =
  // tunnel: carried when the node's 内网地址 names an IPv6 address).
  String ipv6Mode = 'block';

  // Nodes.
  final List<NodeConfig> nodes = [];
  String activeNodeId = '';
  final Map<String, int> latency = {}; // server → ms of a TCP connect probe

  NodeConfig? get activeNode {
    for (final n in nodes) {
      if (n.id == activeNodeId) return n;
    }
    return nodes.isEmpty ? null : nodes.first;
  }

  String get server => activeNode?.server ?? '';
  String get sni => activeNode?.sni ?? 'www.cloudflare.com';

  // Per-app routing (分应用代理).
  String perAppMode = 'off'; // off | allow | block
  List<String> perApp = [];

  // Subscription (订阅): a URL that serves tsubasa:// links.
  String subUrl = '';
  List<String> subNodeIds = [];
  String subUpdated = '';

  // Connection.
  bool running = false;
  bool busy = false;
  String lastError = '';
  RustStats? stats;
  DateTime? since;
  String logBuf = '';

  // Speed history (KB/s), one sample per poll; the chart takes the tail.
  final List<double> downHistory = [];
  final List<double> upHistory = [];
  double downKbps = 0;
  double upKbps = 0;
  int _lastTxBytes = 0;
  int _lastRxBytes = 0;
  DateTime? _lastSampleAt;

  Timer? _tick;
  bool _foreground = true;

  bool get isConnected => running && (stats?.up ?? false);
  int get totalBytesUp => stats?.txBytes ?? 0;
  int get totalBytesDown => stats?.rxBytes ?? 0;

  Future<void> load() async {
    final sp = await SharedPreferences.getInstance();
    themeMode = sp.getString('theme') ?? 'auto';
    palette = sp.getString('palette') ?? 'nozomi';
    split = sp.getString('split') == 'global'
        ? SplitMode.global
        : SplitMode.rule;
    final dm = (sp.getString('domestic') ?? 'cn').trim().toLowerCase();
    domestic = dm.isEmpty ? 'cn' : dm;
    ipv6Mode = sp.getString('ipv6') == 'tunnel' ? 'tunnel' : 'block';
    perAppMode = sp.getString('per_app_mode') ?? 'off';
    perApp = sp.getStringList('per_app') ?? [];
    subUrl = sp.getString('sub_url') ?? '';
    subNodeIds = sp.getStringList('sub_nodes') ?? [];
    subUpdated = sp.getString('sub_updated') ?? '';

    nodes.clear();
    final rawNodes = sp.getString('nodes');
    if (rawNodes != null && rawNodes.isNotEmpty) {
      try {
        final list = jsonDecode(rawNodes);
        if (list is List) {
          for (final e in list) {
            final n = NodeConfig.fromJson(e);
            if (n != null) nodes.add(n);
          }
        }
      } catch (_) {}
    }
    activeNodeId = sp.getString('active_node') ?? '';
    // Older builds kept one node in plain keys: bring it over.
    if (nodes.isEmpty) {
      final legacyServer = sp.getString('server') ?? '';
      if (legacyServer.isNotEmpty) {
        final n = NodeConfig(
          id: 'node-1',
          name: '节点 1',
          server: legacyServer,
          password: sp.getString('password') ?? '',
          sni: sp.getString('sni') ?? 'www.cloudflare.com',
        );
        nodes.add(n);
        activeNodeId = n.id;
        await _persistNodes();
      }
    }
    if (activeNode == null && nodes.isNotEmpty) activeNodeId = nodes.first.id;

    try {
      running = await _ch.invokeMethod<bool>('vpnActive') ?? false;
    } catch (_) {
      running = false;
    }
    if (running) {
      since = DateTime.now();
      _startTick();
    }
    notifyListeners();
  }

  Future<void> _persistNodes() async {
    final sp = await SharedPreferences.getInstance();
    await sp.setString(
      'nodes',
      jsonEncode(nodes.map((n) => n.toJson()).toList()),
    );
    await sp.setString('active_node', activeNodeId);
  }

  void setForeground(bool f) => _foreground = f;

  Future<void> setThemeMode(String m) async {
    themeMode = m;
    notifyListeners();
    final sp = await SharedPreferences.getInstance();
    await sp.setString('theme', m);
  }

  Future<void> setPalette(String id) async {
    palette = id;
    notifyListeners();
    final sp = await SharedPreferences.getInstance();
    await sp.setString('palette', id);
  }

  Future<void> setSplit(SplitMode m) async {
    if (m == split) return;
    split = m;
    notifyListeners();
    final sp = await SharedPreferences.getInstance();
    await sp.setString('split', m == SplitMode.global ? 'global' : 'rule');
    if (isConnected) await restart();
  }

  /// 换出站模式等需要按新配置重来的地方：断开再连（同一个 VPN 权限）。
  Future<void> restart() async {
    if (busy) return;
    await stop();
    await Future<void>.delayed(const Duration(milliseconds: 400));
    await start();
  }

  /// 家乡国家：可选代码表 + 当前国家登记的网段数，来自 Rust 核心。
  Future<void> loadDomesticInfo() async {
    try {
      if (countryCodes.isEmpty) {
        final raw = await _ch.invokeMethod<String>('countries') ?? '[]';
        final list = jsonDecode(raw);
        if (list is List) countryCodes = [for (final e in list) '$e'];
      }
      if (domestic == 'none') {
        domesticCount = 0;
        notifyListeners();
        return;
      }
      final raw =
          await _ch.invokeMethod<String>('domesticInfo', {'cc': domestic}) ??
          '';
      final m = jsonDecode(raw) as Map<String, dynamic>;
      domesticCount = (m['count'] as num?)?.toInt() ?? 0;
      notifyListeners();
    } catch (_) {}
  }

  Future<void> setDomestic(String cc) async {
    var v = cc.trim().toLowerCase();
    if (v.isEmpty) v = 'none';
    if (v == domestic) return;
    domestic = v;
    domesticCount = 0;
    notifyListeners();
    final sp = await SharedPreferences.getInstance();
    await sp.setString('domestic', v);
    await loadDomesticInfo();
    if (isConnected) await restart();
  }

  Future<void> setIpv6Mode(String m) async {
    final v = m == 'tunnel' ? 'tunnel' : 'block';
    if (v == ipv6Mode) return;
    ipv6Mode = v;
    notifyListeners();
    final sp = await SharedPreferences.getInstance();
    await sp.setString('ipv6', v);
    if (isConnected) await restart();
  }

  Future<void> setPerAppMode(String v) async {
    if (perAppMode == v) return;
    perAppMode = v;
    notifyListeners();
    final sp = await SharedPreferences.getInstance();
    await sp.setString('per_app_mode', v);
  }

  Future<void> setPerApp(List<String> packages) async {
    perApp = List<String>.from(packages);
    notifyListeners();
    final sp = await SharedPreferences.getInstance();
    await sp.setStringList('per_app', perApp);
  }

  /// The launchable apps on the device, for the 分应用代理 list.
  Future<List<AppEntry>> listApps() async {
    try {
      final raw = await _ch.invokeMethod<List<dynamic>>('listApps');
      if (raw == null) return [];
      return [
        for (final e in raw)
          if (e is Map)
            AppEntry(
              (e['package'] ?? '').toString(),
              (e['label'] ?? '').toString(),
            ),
      ].where((a) => a.package.isNotEmpty).toList();
    } catch (_) {
      return [];
    }
  }

  /// The core's recent log lines (ring buffer in Rust).
  Future<void> pullLogs() async {
    try {
      logBuf = await _ch.invokeMethod<String>('logs') ?? '';
    } catch (_) {}
    notifyListeners();
  }

  // 节点测速: a download run by the core over the tunnel's own streams.
  double? speedMbps;
  int speedTtfbMs = 0;
  bool speedTesting = false;
  String speedError = '';

  /// 节点测速: the app's own sockets are outside the VPN, so the core fetches
  /// speed.cloudflare.com/__down (10 MiB) over a stream and reports the rate.
  Future<void> runSpeedTest() async {
    if (speedTesting) return;
    speedTesting = true;
    speedError = '';
    notifyListeners();
    try {
      if (!isConnected) {
        speedError = '未连接';
      } else {
        const host = 'speed.cloudflare.com';
        String? ip;
        try {
          final addrs = await InternetAddress.lookup(host)
              .timeout(const Duration(seconds: 6));
          for (final a in addrs) {
            if (a.type == InternetAddressType.IPv4) {
              ip = a.address;
              break;
            }
          }
        } catch (_) {}
        if (ip == null) {
          speedError = '测速失败：域名解析失败';
        } else {
          const bytes = 10 * 1024 * 1024;
          final req =
              'GET /__down?bytes=$bytes HTTP/1.1\r\n'
              'Host: $host\r\n'
              'User-Agent: yamabiko-rust\r\n'
              'Accept: */*\r\n'
              'Connection: close\r\n'
              '\r\n';
          final raw = await _ch.invokeMethod<String>('fetch', {
            'addr': '$ip:80',
            'request': req,
            'maxBytes': bytes + 65536,
            'timeoutMs': 30000,
          });
          final m = jsonDecode(raw ?? '') as Map<String, dynamic>;
          if (m['ok'] == true) {
            speedMbps = (m['mbps'] as num?)?.toDouble();
            speedTtfbMs = (m['ttfb_ms'] as num?)?.toInt() ?? 0;
          } else {
            final msg = '${m['error'] ?? ''}'.trim();
            speedError = '测速失败：${msg.isEmpty ? '核心没有返回' : msg}';
          }
        }
      }
    } catch (e) {
      speedError = '测速失败：$e';
    } finally {
      speedTesting = false;
      notifyListeners();
    }
  }

  /// Fetches the subscription at [url] and replaces the nodes the last
  /// subscription gave; nodes added by hand stay. Returns '' on success, a
  /// message otherwise.
  Future<String> updateSubscription(String url) async {
    final u = url.trim();
    if (u.isEmpty) return '订阅链接为空';
    final Uri uri;
    try {
      uri = Uri.parse(u);
    } catch (_) {
      return '订阅链接无效';
    }
    if (uri.scheme != 'http' && uri.scheme != 'https') {
      return '订阅链接需要 http(s)://';
    }
    String text;
    try {
      final client = HttpClient()
        ..connectionTimeout = const Duration(seconds: 15);
      try {
        final req = await client
            .getUrl(uri)
            .timeout(const Duration(seconds: 20));
        req.headers.set('User-Agent', 'yamabiko-rust');
        final resp = await req.close().timeout(const Duration(seconds: 20));
        if (resp.statusCode != 200) {
          return '订阅服务器返回 ${resp.statusCode}';
        }
        text = await resp
            .transform(utf8.decoder)
            .join()
            .timeout(const Duration(seconds: 20));
      } finally {
        client.close(force: true);
      }
    } catch (e) {
      return '订阅更新失败：$e';
    }

    final parsed = parseSubscriptionText(text);
    if (parsed.isEmpty) return '订阅里没有 tsubasa:// 节点';

    final fresh = <NodeConfig>[];
    final seen = <String>{};
    for (final n in parsed) {
      final key = '${n.server}|${n.password}';
      if (seen.add(key)) fresh.add(n);
    }
    final oldIds = subNodeIds.toSet();
    nodes.removeWhere((n) => oldIds.contains(n.id));
    // _newNodeId uses the clock; make sure no two share the same id.
    final used = <String>{};
    for (final n in fresh) {
      var id = _newNodeId();
      var k = 0;
      while (!used.add(id)) {
        id = '${n.id}-${++k}';
      }
      n.id = id;
      nodes.add(n);
    }
    subNodeIds = [for (final n in fresh) n.id];
    if (activeNodeId.isEmpty && nodes.isNotEmpty) {
      activeNodeId = nodes.first.id;
    } else if (!nodes.any((n) => n.id == activeNodeId) && nodes.isNotEmpty) {
      activeNodeId = nodes.first.id;
    }
    subUrl = u;
    final now = DateTime.now();
    String two(int v) => v.toString().padLeft(2, '0');
    subUpdated =
        '${now.year}-${two(now.month)}-${two(now.day)} ${two(now.hour)}:${two(now.minute)}';
    final sp = await SharedPreferences.getInstance();
    await sp.setString('sub_url', subUrl);
    await sp.setStringList('sub_nodes', subNodeIds);
    await sp.setString('sub_updated', subUpdated);
    await _persistNodes();
    notifyListeners();
    return '';
  }

  /// The nodes a subscription body holds: plain or base64-wrapped tsubasa://
  /// links, one per line; other lines are skipped.
  static List<NodeConfig> parseSubscriptionText(String text) {
    var body = text.trim();
    if (!body.contains('tsubasa://')) {
      try {
        final dec = utf8.decode(
          base64Decode(body.replaceAll(RegExp(r'\s+'), '')),
        );
        if (dec.contains('tsubasa://')) body = dec;
      } catch (_) {}
    }
    final out = <NodeConfig>[];
    for (final line in body.split(RegExp(r'\r?\n'))) {
      final t = line.trim();
      if (!t.startsWith('tsubasa://')) continue;
      final n = NodeConfig.parseLink(t);
      if (n != null) out.add(n);
    }
    return out;
  }

  String _newNodeId() => 'node-${DateTime.now().millisecondsSinceEpoch}';

  Future<NodeConfig> addNode({
    required String name,
    required String server,
    required String password,
    required String sni,
    String tunAddr = '',
    bool obfs = true,
    String obfsPrefix = 'none',
    int paths = 1,
    String transport = 'auto',
    String hop = '',
    bool fec = true,
    String look = '',
  }) async {
    final sn = sni.trim();
    final n = NodeConfig(
      id: _newNodeId(),
      name: name.trim(),
      server: server.trim(),
      password: password.trim(),
      sni: sn.isEmpty ? 'www.cloudflare.com' : sn,
      tunAddr: tunAddr.trim(),
      obfs: obfs,
      obfsPrefix: obfsPrefix == 'tls' ? 'tls' : 'none',
      paths: paths.clamp(1, 8),
      transport: NodeConfig._normTransport(transport),
      hop: hop.trim(),
      fec: fec,
      look: (look == 'quic' || look == 'tls') ? look : '',
    );
    nodes.add(n);
    if (activeNodeId.isEmpty) activeNodeId = n.id;
    await _persistNodes();
    notifyListeners();
    return n;
  }

  /// Adds an already-built node (import / subscription).
  Future<NodeConfig> addParsedNode(NodeConfig n) async {
    n.id = _newNodeId();
    nodes.add(n);
    if (activeNodeId.isEmpty) activeNodeId = n.id;
    await _persistNodes();
    notifyListeners();
    return n;
  }

  Future<void> updateNode(
    String id, {
    required String name,
    required String server,
    required String password,
    required String sni,
    String tunAddr = '',
    bool obfs = true,
    String obfsPrefix = 'none',
    int paths = 1,
    String transport = 'auto',
    String hop = '',
    bool fec = true,
    String look = '',
  }) async {
    for (final n in nodes) {
      if (n.id == id) {
        final sn = sni.trim();
        n.name = name.trim();
        n.server = server.trim();
        n.password = password.trim();
        n.sni = sn.isEmpty ? 'www.cloudflare.com' : sn;
        n.tunAddr = tunAddr.trim();
        n.obfs = obfs;
        n.obfsPrefix = obfsPrefix == 'tls' ? 'tls' : 'none';
        n.paths = paths.clamp(1, 8);
        n.transport = NodeConfig._normTransport(transport);
        n.hop = hop.trim();
        n.fec = fec;
        n.look = (look == 'quic' || look == 'tls') ? look : '';
      }
    }
    await _persistNodes();
    notifyListeners();
  }

  Future<void> deleteNode(String id) async {
    nodes.removeWhere((n) => n.id == id);
    if (activeNodeId == id) activeNodeId = nodes.isEmpty ? '' : nodes.first.id;
    await _persistNodes();
    notifyListeners();
  }

  Future<void> selectNode(String id) async {
    activeNodeId = id;
    await _persistNodes();
    notifyListeners();
  }

  /// TCP connect round-trip to every node's server (direct — the app itself
  /// is never inside the tunnel).
  Future<void> probeLatencies() async {
    for (final n in nodes) {
      final i = n.server.lastIndexOf(':');
      if (i <= 0) continue;
      final host = n.server.substring(0, i);
      final port = int.tryParse(n.server.substring(i + 1));
      if (port == null) continue;
      try {
        final sw = Stopwatch()..start();
        final sock = await Socket.connect(
          host,
          port,
          timeout: const Duration(seconds: 3),
        );
        sw.stop();
        sock.destroy();
        latency[n.server] = sw.elapsedMilliseconds;
      } catch (_) {
        latency[n.server] = -1;
      }
      notifyListeners();
    }
  }

  Future<void> start() async {
    if (busy || running) return;
    final node = activeNode;
    if (node == null || node.server.isEmpty || node.password.isEmpty) {
      lastError = '先去「代理」里填好服务器和密码';
      notifyListeners();
      return;
    }
    busy = true;
    lastError = '';
    stats = null;
    _resetSpeed();
    notifyListeners();
    try {
      // 端口跳跃: a random port of the configured range for this connect
      // (the node's firewall forwards the whole range to its listener).
      var server = node.server;
      final hr = node.hopRange;
      if (hr != null) {
        server = node.serverAt(hr.$1 + _rng.nextInt(hr.$2 - hr.$1 + 1));
      }
      // route.ipv6 = tunnel: the stack carries IPv6 when 内网地址 names an
      // IPv6 address. Blank/4-only 内网地址 gets the default fd09::2/64; in
      // block mode the IPv6 address is left out and IPv6 stays on the phone.
      var tunAddr = node.tunAddr.trim();
      if (ipv6Mode == 'tunnel' &&
          !tunAddr.split(',').any((e) => e.contains(':'))) {
        tunAddr = tunAddr.isEmpty
            ? '10.9.0.2/24,fd09::2/64'
            : '$tunAddr,fd09::2/64';
      }
      final ok = await _ch.invokeMethod<bool>('startVpn', {
        'server': server,
        'password': node.password,
        'sni': node.sni,
        'tunAddr': tunAddr,
        'domestic': domestic == 'none' ? '' : domestic,
        'perAppMode': perAppMode,
        'perApp': perAppMode == 'off' ? <String>[] : perApp,
        'split': split == SplitMode.global ? 'global' : 'rule',
      });
      if (ok == true) {
        running = true;
        since = DateTime.now();
        _startTick();
      } else {
        lastError = '未授予 VPN 权限';
      }
    } on PlatformException catch (e) {
      lastError = e.message ?? e.code;
    } catch (e) {
      lastError = '$e';
    }
    busy = false;
    notifyListeners();
  }

  Future<void> stop() async {
    if (busy) return;
    busy = true;
    notifyListeners();
    try {
      await _ch.invokeMethod<bool>('stopVpn');
    } catch (_) {}
    busy = false;
    running = false;
    stats = null;
    since = null;
    _stopTick();
    _resetSpeed();
    notifyListeners();
  }

  void _startTick() {
    _tick?.cancel();
    _tick = Timer.periodic(const Duration(milliseconds: 500), (_) => _poll());
  }

  void _stopTick() {
    _tick?.cancel();
    _tick = null;
  }

  void _resetSpeed() {
    downHistory.clear();
    upHistory.clear();
    downKbps = 0;
    upKbps = 0;
    _lastTxBytes = 0;
    _lastRxBytes = 0;
    _lastSampleAt = null;
  }

  Future<void> _poll() async {
    try {
      final raw = await _ch.invokeMethod<String>('stats') ?? '';
      final s = RustStats.tryDecode(raw);
      if (s != null) {
        stats = s;
        _sampleSpeed(s);
      }
      final active = await _ch.invokeMethod<bool>('vpnActive') ?? false;
      if (!active && running) {
        running = false;
        since = null;
        _stopTick();
        if (s != null && s.err.isNotEmpty) lastError = s.err;
        stats = null;
        _resetSpeed();
      }
    } catch (_) {}
    if (_foreground) notifyListeners();
  }

  void _sampleSpeed(RustStats s) {
    final now = DateTime.now();
    final last = _lastSampleAt;
    if (last != null) {
      final dt = now.difference(last).inMilliseconds / 1000.0;
      if (dt >= 0.2) {
        final tx = s.txBytes >= _lastTxBytes
            ? s.txBytes - _lastTxBytes
            : s.txBytes;
        final rx = s.rxBytes >= _lastRxBytes
            ? s.rxBytes - _lastRxBytes
            : s.rxBytes;
        upKbps = tx / dt / 1024;
        downKbps = rx / dt / 1024;
        upHistory.add(upKbps);
        downHistory.add(downKbps);
        while (downHistory.length > 120) {
          downHistory.removeAt(0);
          upHistory.removeAt(0);
        }
      }
    }
    _lastSampleAt = now;
    _lastTxBytes = s.txBytes;
    _lastRxBytes = s.rxBytes;
  }

  Duration? get uptime =>
      since == null ? null : DateTime.now().difference(since!);
}
