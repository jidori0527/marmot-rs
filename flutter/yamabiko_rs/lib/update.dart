// Yamabiko Rust — update check: asks GitHub for the repo's newest release.
//
// GitHub's release answer is the source of truth; when it is unreachable the
// check simply fails and the UI says so (no fallback host for this build).

import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

import 'theme.dart';

const kUpdateReleaseUrl =
    'https://api.github.com/repos/jidori0527/yamabiko-rs/releases/latest';

const MethodChannel _ch = MethodChannel('yamabiko_rs');

class ReleaseInfo {
  final String version;
  final String notes;
  final String url;
  const ReleaseInfo({
    required this.version,
    required this.notes,
    required this.url,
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
    if (m is! Map) return null;
    final tag = (m['tag_name'] as String?) ?? '';
    if (tag.isEmpty) return null;
    return ReleaseInfo(
      version: tag.startsWith('v') ? tag.substring(1) : tag,
      notes: (m['body'] as String?) ?? '',
      url: (m['html_url'] as String?) ?? '',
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
