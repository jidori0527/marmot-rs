// Custom rule sets for yamabiko (trial / Go core and yamabiko-rs).
//
// The Bettbox UI offers "分流管理 → 自定义规则集": a URL, a behaviour
// (domain / ipcidr) and a target (direct / proxy / block).  Both yamabiko
// cores already understand the resulting rules:
//
//   * trial (Go): `list,<file>,<verdict>` in [route].rules, and its list
//     parser accepts Clash-style / YAML payload / plain domain lines.
//   * yamabiko-rs: `kind|value|verdict` lines (and `@<path>` to include a
//     file) consumed by crates/tsubasa-core/src/rules.rs.
//
// This module downloads a rule set, converts it to either wire format, caches
// the converted file in the app's private files dir and persists the user's
// list in SharedPreferences.  No changes to the Go or Rust cores are needed.
//
// MRS binary rule sets are NOT supported: both cores read text lists.  Use
// YAML (`payload:`), Clash text lists or plain domain/CIDR lists.

import 'dart:convert';
import 'dart:io';

import 'material_stub.dart';
import 'sp_stub.dart';

import 'rule_set_convert.dart';

export 'rule_set_convert.dart' show RuleFormat;

class CustomRuleSet {
  final String url;
  final String name;
  final String behavior; // domain | ipcidr
  final String verdict; // direct | proxy | block
  final bool enabled;

  static const behaviors = ['domain', 'ipcidr'];
  static const verdicts = ['direct', 'proxy', 'block'];

  const CustomRuleSet({
    required this.url,
    required this.name,
    required this.behavior,
    required this.verdict,
    this.enabled = true,
  });

  factory CustomRuleSet.fromJson(Object? raw) {
    if (raw is! Map)
      return const CustomRuleSet(
        url: '',
        name: '',
        behavior: 'domain',
        verdict: 'proxy',
      );
    final url = (raw['url'] as String?)?.trim() ?? '';
    if (url.isEmpty || !isValidUrl(url)) {
      return const CustomRuleSet(
        url: '',
        name: '',
        behavior: 'domain',
        verdict: 'proxy',
      );
    }
    final behavior = raw['behavior'] == 'ipcidr' ? 'ipcidr' : 'domain';
    final verdict = verdicts.contains(raw['verdict'])
        ? '${raw['verdict']}'
        : 'proxy';
    final name = (raw['name'] as String?)?.trim() ?? displayNameOf(url);
    return CustomRuleSet(
      url: url,
      name: name,
      behavior: behavior,
      verdict: verdict,
      enabled: raw['enabled'] != false,
    );
  }

  Map<String, dynamic> toJson() => {
    'url': url,
    'name': name,
    'behavior': behavior,
    'verdict': verdict,
    'enabled': enabled,
  };

  CustomRuleSet copyWith({
    String? url,
    String? name,
    String? behavior,
    String? verdict,
    bool? enabled,
  }) {
    return CustomRuleSet(
      url: url ?? this.url,
      name: name ?? this.name,
      behavior: behavior ?? this.behavior,
      verdict: verdict ?? this.verdict,
      enabled: enabled ?? this.enabled,
    );
  }

  static bool isValidUrl(String value) {
    final uri = Uri.tryParse(value.trim());
    return uri != null &&
        (uri.scheme == 'http' || uri.scheme == 'https') &&
        uri.host.isNotEmpty;
  }

  static String guessBehavior(String url) {
    final path = Uri.tryParse(url.trim())?.path.toLowerCase() ?? '';
    return RegExp(r'geoip|ipcidr|(^|[/_.-])ip([/_.-]|$)').hasMatch(path)
        ? 'ipcidr'
        : 'domain';
  }

  static String displayNameOf(String url) {
    final uri = Uri.tryParse(url.trim());
    final leaf = uri?.pathSegments.isEmpty ?? true
        ? uri?.host ?? '规则集'
        : uri!.pathSegments.last;
    return leaf.isEmpty ? '规则集' : leaf;
  }

  bool get isIp => behavior == 'ipcidr';
}

/// A downloaded and converted rule set, as persisted for the cores.
class CustomRuleSetFile {
  final String url;
  final String path;
  final String verdict;
  final String behavior;
  final int count;

  const CustomRuleSetFile({
    required this.url,
    required this.path,
    required this.verdict,
    required this.behavior,
    required this.count,
  });

  factory CustomRuleSetFile.fromJson(Object? raw) {
    if (raw is! Map)
      return const CustomRuleSetFile(
        url: '',
        path: '',
        verdict: 'proxy',
        behavior: 'domain',
        count: 0,
      );
    return CustomRuleSetFile(
      url: (raw['url'] as String?) ?? '',
      path: (raw['path'] as String?) ?? '',
      verdict: (raw['verdict'] as String?) ?? 'proxy',
      behavior: (raw['behavior'] as String?) ?? 'domain',
      count: (raw['count'] as num?)?.toInt() ?? 0,
    );
  }

  Map<String, dynamic> toJson() => {
    'url': url,
    'path': path,
    'verdict': verdict,
    'behavior': behavior,
    'count': count,
  };
}

class CustomRuleSetStore {
  final RuleFormat format;
  final Future<String> Function() filesDir;
  final VoidCallback? notify;
  final Future<void> Function()? onChanged;

  List<CustomRuleSet> sets = [];
  List<CustomRuleSetFile> files = [];
  String defaultVerdict = 'proxy';
  DateTime? lastRefresh;
  bool busy = false;
  String lastError = '';

  CustomRuleSetStore({
    required this.format,
    required this.filesDir,
    this.notify,
    this.onChanged,
  });

  int get totalRules => files.fold(0, (a, f) => a + f.count);

  /// `list,<file>,<verdict>` lines for the Go core's [route].rules.
  List<String> configLines() => [
    for (final f in files)
      if (f.path.isNotEmpty && File(f.path).existsSync())
        'list,${f.path},${f.verdict}',
  ];

  /// `@<path>` lines for the Rust core's rules text.
  List<String> wirePaths() => [
    for (final f in files)
      if (f.path.isNotEmpty && File(f.path).existsSync()) '@${f.path}',
  ];

  Future<void> load() async {
    final sp = await SharedPreferences.getInstance();
    try {
      sets = (jsonDecode(sp.getString('customRuleSets') ?? '[]') as List)
          .map(CustomRuleSet.fromJson)
          .where((s) => s.url.isNotEmpty)
          .toList();
    } catch (_) {
      sets = [];
    }
    try {
      files = (jsonDecode(sp.getString('customRuleSetFiles') ?? '[]') as List)
          .map(CustomRuleSetFile.fromJson)
          .where((f) => f.path.isNotEmpty && File(f.path).existsSync())
          .toList();
    } catch (_) {
      files = [];
    }
    defaultVerdict =
        CustomRuleSet.verdicts.contains(sp.getString('customRuleSetDefault'))
        ? sp.getString('customRuleSetDefault')!
        : 'proxy';
    final ts = sp.getInt('customRuleSetRefresh');
    if (ts != null) lastRefresh = DateTime.fromMillisecondsSinceEpoch(ts);
    notify?.call();
  }

  Future<void> _save() async {
    final sp = await SharedPreferences.getInstance();
    await sp.setString(
      'customRuleSets',
      jsonEncode(sets.map((s) => s.toJson()).toList()),
    );
    await sp.setString(
      'customRuleSetFiles',
      jsonEncode(files.map((f) => f.toJson()).toList()),
    );
    await sp.setString('customRuleSetDefault', defaultVerdict);
    if (lastRefresh != null) {
      await sp.setInt(
        'customRuleSetRefresh',
        lastRefresh!.millisecondsSinceEpoch,
      );
    }
    notify?.call();
  }

  Future<void> persist() => _save();

  Future<void> add(CustomRuleSet set) async {
    sets = [...sets, set];
    await _save();
    await refreshAll();
  }

  Future<void> remove(int index) async {
    if (index < 0 || index >= sets.length) return;
    final url = sets[index].url;
    sets = [...sets]..removeAt(index);
    files = [...files]..removeWhere((f) => f.url == url);
    await _save();
    await onChanged?.call();
  }

  Future<void> setEnabled(int index, bool value) async {
    if (index < 0 || index >= sets.length) return;
    sets = [...sets];
    sets[index] = sets[index].copyWith(enabled: value);
    if (!value) {
      files = [...files]..removeWhere((f) => f.url == sets[index].url);
    }
    await _save();
    if (value && !files.any((f) => f.url == sets[index].url)) {
      await refreshAll(); // first enable: there is no local copy yet
    } else {
      await onChanged?.call();
    }
  }

  Future<void> setDefaultVerdict(String value) async {
    if (!CustomRuleSet.verdicts.contains(value)) return;
    defaultVerdict = value;
    await _save();
  }

  /// Refresh once a day, silently.  Call from AppState.load().
  Future<void> autoRefresh() async {
    if (sets.isEmpty) return;
    final now = DateTime.now();
    if (lastRefresh != null &&
        now.difference(lastRefresh!).inHours < 24 &&
        files.isNotEmpty) {
      return;
    }
    await refreshAll();
  }

  Future<String> refreshAll() async {
    if (busy) return '正在更新中';
    busy = true;
    lastError = '';
    notify?.call();
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 15)
      ..userAgent = 'yamabiko-custom-rules/1.0';
    try {
      final dir = await filesDir();
      if (dir.isEmpty) {
        lastError = '取不到应用目录';
        return lastError;
      }
      final folder = '$dir/custom_rule_sets';
      Directory(folder).createSync(recursive: true);
      final next = <CustomRuleSetFile>[];
      final errors = <String>[];
      for (final set in sets) {
        if (!set.enabled) continue;
        final ext = format == RuleFormat.wire ? 'txt' : 'list';
        final base = '$folder/${_hash(set.url)}';
        final path = '$base.$ext';
        final rawPath = '$base.raw';
        final rawFile = File(rawPath);
        String body;
        try {
          final req = await client
              .getUrl(Uri.parse(set.url))
              .timeout(const Duration(seconds: 20));
          final resp = await req.close().timeout(const Duration(seconds: 30));
          if (resp.statusCode != 200) {
            await resp.drain<void>();
            throw HttpException('HTTP ${resp.statusCode}');
          }
          final bytes = await resp
              .timeout(const Duration(seconds: 60))
              .fold<List<int>>(<int>[], (all, chunk) => all..addAll(chunk));
          body = utf8.decode(bytes, allowMalformed: true);
          if (body.contains('\u0000')) {
            throw const FormatException('MRS binary is not supported');
          }
          final tmp = File('$rawPath.tmp');
          tmp.writeAsStringSync(body, flush: true);
          tmp.renameSync(rawPath);
        } catch (e) {
          if (rawFile.existsSync()) {
            body = rawFile.readAsStringSync(); // stale copy is better than none
          } else {
            errors.add('${set.name}: $e');
            continue;
          }
        }
        final lines = convert(body, set, format);
        if (lines.isEmpty) {
          errors.add('${set.name}: 没有可用的规则');
          continue;
        }
        final out = File(path);
        out.writeAsStringSync('${lines.join('\n')}\n', flush: true);
        next.add(
          CustomRuleSetFile(
            url: set.url,
            path: path,
            verdict: set.verdict,
            behavior: set.behavior,
            count: lines.length,
          ),
        );
      }
      files = next;
      lastRefresh = DateTime.now();
      lastError = errors.join('；');
      await _save();
      await onChanged?.call();
      return lastError;
    } catch (e) {
      lastError = '$e';
      return lastError;
    } finally {
      client.close(force: true);
      busy = false;
      notify?.call();
    }
  }

  /// Convert one list body to the lines the selected core reads.
  static List<String> convert(
    String body,
    CustomRuleSet set,
    RuleFormat format,
  ) => convertRuleSet(
    body,
    behavior: set.behavior,
    verdict: set.verdict,
    format: format,
  );

  static String _hash(String s) {
    var h = 0x811c9dc5;
    for (final c in s.codeUnits) {
      h = ((h ^ c) * 0x01000193) & 0xffffffff;
    }
    return h.toRadixString(16).padLeft(8, '0');
  }
}
