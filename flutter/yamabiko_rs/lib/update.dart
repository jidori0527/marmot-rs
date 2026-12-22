// Yamabiko Rust — update check: asks GitHub for the repo's newest release.
//
// GitHub's release answer is the source of truth; when it is unreachable the
// check simply fails and the UI says so (no fallback host for this build).

import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

import 'theme.dart';

const kUpdateReleaseUrl =
    'https://api.github.com/repos/jidori0527/marmot-rs/releases?per_page=30';

const MethodChannel _ch = MethodChannel('yamabiko_rs');

class ReleaseInfo {
  final String version;
  final String notes;
  final String url;
  final String apkUrl;
  const ReleaseInfo({
    required this.version,
    required this.notes,
    required this.url,
    this.apkUrl = '',
  });
}

/// Dotted version compare: positive when [a] is newer than [b].
int compareVersions(String a, String b) {
  final pa = a.split('.');
  final pb = b.split('.');
  final n = pa.length > pb.length ? pa.length : pb.length;
  for (var i = 0; i < n; i++) {
    final x = i < pa.length ? (int.tryParse(pa[i]) ?? 0) : 0;
    final y = i < pb.length ? (int.tryParse(pb[i]) ?? 0) : 0;
    if (x != y) return x > y ? 1 : -1;
  }
  return 0;
}

Future<ReleaseInfo?> fetchLatestRelease() async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 8);
  try {
    final req = await client
        .getUrl(Uri.parse(kUpdateReleaseUrl))
        .timeout(const Duration(seconds: 10));
    req.headers.set('User-Agent', 'Yamabiko-Rust/$kAppVersion');
    req.headers.set('Accept', 'application/vnd.github+json');
    final res = await req.close().timeout(const Duration(seconds: 10));
    if (res.statusCode != 200) return null;
    final text = await res
        .transform(utf8.decoder)
        .join()
        .timeout(const Duration(seconds: 20));
    final m = jsonDecode(text);
    final list = m is List ? m : [if (m is Map) m];
    final wantSuffix = Platform.isAndroid ? '.apk' : '.ipa';
    Map? chosen;
    var apkUrl = '';
    for (final r in list) {
      if (r is! Map || r['draft'] == true || r['prerelease'] == true) continue;
      final assets = r['assets'];
      if (assets is! List) continue;
      String hit = '';
      for (final a in assets) {
        if (a is Map &&
            a['name'] is String &&
            (a['name'] as String).endsWith(wantSuffix)) {
          hit = (a['browser_download_url'] as String?) ?? '';
          if (hit.isNotEmpty) break;
        }
      }
      if (hit.isEmpty) continue;
      chosen = r;
      apkUrl = hit;
      break;
    }
    if (chosen == null) return null;
    final tag = ((chosen['tag_name'] as String?) ?? '').trim();
    if (tag.isEmpty) return null;
    return ReleaseInfo(
      version: tag.startsWith('v') ? tag.substring(1) : tag,
      notes: (chosen['body'] as String?) ?? '',
      url: (chosen['html_url'] as String?) ?? '',
      apkUrl: apkUrl,
    );
  } catch (_) {
    return null;
  } finally {
    client.close(force: true);
  }
}

/// Opens a URL in the system browser (Kotlin side of the `yamabiko_rs` channel).
Future<bool> openExternal(String url) async {
  try {
    return await _ch.invokeMethod<bool>('openUrl', {'url': url}) ?? false;
  } catch (_) {
    return false;
  }
}

/// Hands an APK URL to Android's DownloadManager; its notification installs it.
Future<bool> downloadUpdate(String url) async {
  try {
    return await _ch.invokeMethod<bool>('downloadApk', {'url': url}) ?? false;
  } catch (_) {
    return false;
  }
}
