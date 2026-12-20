// Yamabiko Rust — application state.
//
// One ChangeNotifier the UI listens to: preferences (palette, theme), the
// saved nodes and which one is active, and the connection — a Kotlin
// VpnService driving the Rust core (crates/yamabiko-android). The counters
// come from the core as one JSON string (RustTunnel.nativeStats).

import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

enum SplitMode { rule, global }

/// A node the user can connect to: where the server is, the password, the
/// look SNI, plus a label for the list.
class NodeConfig {
  String id;
  String name;
  String server;
  String password;
  String sni;

  NodeConfig({
    required this.id,
    required this.name,
    required this.server,
    required this.password,
    required this.sni,
  });

  Map<String, dynamic> toJson() => {
    'id': id,
    'name': name,
    'server': server,
    'password': password,
    'sni': sni,
  };

  static NodeConfig? fromJson(Object? raw) {
    if (raw is! Map) return null;
    final server = (raw['server'] as String?) ?? '';
    if (server.isEmpty) return null;
    final rawSni = (raw['sni'] as String?) ?? '';
    return NodeConfig(
      id: (raw['id'] as String?) ?? '',
      name: (raw['name'] as String?) ?? '',
      server: server,
      password: (raw['password'] as String?) ?? '',
      sni: rawSni.isEmpty ? 'www.cloudflare.com' : rawSni,
    );
  }
}

/// One sample of the native core's counters.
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
        err: (m['err'] as String?) ?? '',
      );
    } catch (_) {
      return null;
    }
  }
}

class AppState extends ChangeNotifier {
  AppState._();

  static final AppState instance = AppState._();
  static const MethodChannel _ch = MethodChannel('yamabiko_rs');

  String themeMode = 'auto';
  String palette = 'nozomi';
  SplitMode split = SplitMode.rule;

  // Nodes.
  final List<NodeConfig> nodes = [];
  String activeNodeId = '';

  NodeConfig? get activeNode {
    for (final n in nodes) {
      if (n.id == activeNodeId) return n;
    }
    return nodes.isEmpty ? null : nodes.first;
  }

  String get server => activeNode?.server ?? '';
  String get sni => activeNode?.sni ?? 'www.cloudflare.com';

  // Connection.
  bool running = false;
  bool busy = false;
  String lastError = '';
  RustStats? stats;
  DateTime? since;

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

  Future<void> load() async {
    final sp = await SharedPreferences.getInstance();
    themeMode = sp.getString('theme') ?? 'auto';
    palette = sp.getString('palette') ?? 'nozomi';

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

  void setSplit(SplitMode m) {
    split = m;
    notifyListeners();
  }

  String _newNodeId() => 'node-${DateTime.now().millisecondsSinceEpoch}';

  Future<NodeConfig> addNode({
    required String name,
    required String server,
    required String password,
    required String sni,
  }) async {
    final sn = sni.trim();
    final n = NodeConfig(
      id: _newNodeId(),
      name: name.trim(),
      server: server.trim(),
      password: password.trim(),
      sni: sn.isEmpty ? 'www.cloudflare.com' : sn,
    );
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
  }) async {
    for (final n in nodes) {
      if (n.id == id) {
        final sn = sni.trim();
        n.name = name.trim();
        n.server = server.trim();
        n.password = password.trim();
        n.sni = sn.isEmpty ? 'www.cloudflare.com' : sn;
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

  Future<void> start() async {
    if (busy || running) return;
    final node = activeNode;
    if (node == null || node.server.isEmpty || node.password.isEmpty) {
      lastError = '先去「节点」里填好服务器和密码';
      notifyListeners();
      return;
    }
    busy = true;
    lastError = '';
    stats = null;
    _resetSpeed();
    notifyListeners();
    try {
      final ok = await _ch.invokeMethod<bool>('startVpn', {
        'server': node.server,
        'password': node.password,
        'sni': node.sni,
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
