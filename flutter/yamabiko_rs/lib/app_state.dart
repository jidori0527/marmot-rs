// Yamabiko Rust — application state.
//
// One ChangeNotifier the UI listens to: preferences (palette, theme), the node
// settings (server, password, SNI) and the connection, which is a Kotlin
// VpnService driving the Rust core (crates/yamabiko-android). The counters
// come from the core as one JSON string (RustTunnel.nativeStats).

import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

enum SplitMode { rule, global }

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

  // Node settings.
  String server = '';
  String password = '';
  String sni = 'www.cloudflare.com';

  // Connection.
  bool running = false;
  bool busy = false;
  String lastError = '';
  RustStats? stats;
  DateTime? since;

  Timer? _tick;
  bool _foreground = true;

  bool get isConnected => running && (stats?.up ?? false);

  Future<void> load() async {
    final sp = await SharedPreferences.getInstance();
    themeMode = sp.getString('theme') ?? 'auto';
    palette = sp.getString('palette') ?? 'nozomi';
    server = sp.getString('server') ?? '';
    password = sp.getString('password') ?? '';
    sni = sp.getString('sni') ?? 'www.cloudflare.com';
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

  Future<void> saveConfig({
    required String server,
    required String password,
    required String sni,
  }) async {
    final s = server.trim();
    this.server = s;
    this.password = password.trim();
    final sn = sni.trim();
    this.sni = sn.isEmpty ? 'www.cloudflare.com' : sn;
    lastError = '';
    notifyListeners();
    final sp = await SharedPreferences.getInstance();
    await sp.setString('server', this.server);
    await sp.setString('password', this.password);
    await sp.setString('sni', this.sni);
  }

  Future<void> start() async {
    if (busy || running) return;
    if (server.isEmpty || password.isEmpty) {
      lastError = '先到「设置」里填好服务器和密码';
      notifyListeners();
      return;
    }
    busy = true;
    lastError = '';
    stats = null;
    notifyListeners();
    try {
      final ok = await _ch.invokeMethod<bool>('startVpn', {
        'server': server,
        'password': password,
        'sni': sni,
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
    notifyListeners();
  }

  void _startTick() {
    _tick?.cancel();
    _tick = Timer.periodic(
      const Duration(milliseconds: 500),
      (_) => _poll(),
    );
  }

  void _stopTick() {
    _tick?.cancel();
    _tick = null;
  }

  Future<void> _poll() async {
    try {
      final raw = await _ch.invokeMethod<String>('stats') ?? '';
      final s = RustStats.tryDecode(raw);
      if (s != null) stats = s;
      final active = await _ch.invokeMethod<bool>('vpnActive') ?? false;
      if (!active && running) {
        running = false;
        since = null;
        _stopTick();
        if (s != null && s.err.isNotEmpty) lastError = s.err;
        stats = null;
      }
    } catch (_) {}
    if (_foreground) notifyListeners();
  }

  Duration? get uptime =>
      since == null ? null : DateTime.now().difference(since!);
}
