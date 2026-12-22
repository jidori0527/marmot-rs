// In-app feedback and error reports. The endpoint is a Cloudflare Worker
// that stores each report in D1 for later triage; no token ships in the app.
import 'dart:convert';
import 'dart:io';

import 'theme.dart';

const String kFeedbackEndpoint =
    'https://feedback.1122275.xyz/feedback';

/// POST one feedback / crash / connection-error report. Never throws.
Future<bool> sendFeedback({
  required String kind,
  required String message,
  String logs = '',
  String meta = '',
  Map<String, dynamic> extra = const {},
}) async {
  final platform = Platform.isIOS ? 'ios' : 'android';
  final platformKind = '$kind-$platform';
  final context = <String, dynamic>{
    'app': 'Marmot Rust',
    'version': kAppVersion,
    'platform': platform,
    'os': Platform.operatingSystemVersion,
    'locale': Platform.localeName,
    'at': DateTime.now().toUtc().toIso8601String(),
    ...extra,
  };
  final client = HttpClient()
    ..connectionTimeout = const Duration(seconds: 8)
    ..idleTimeout = const Duration(seconds: 2);
  try {
    final req = await client
        .postUrl(Uri.parse(kFeedbackEndpoint))
        .timeout(const Duration(seconds: 10));
    req.headers.contentType = ContentType.json;
    req.write(
      jsonEncode({
        'kind': platformKind,
        'message': message,
        'logs': logs,
        'meta': meta,
        'platform': platform,
        'version': kAppVersion,
        'context': context,
      }),
    );
    final res = await req.close().timeout(const Duration(seconds: 12));
    final body = await res.transform(utf8.decoder).join();
    if (res.statusCode != 200) return false;
    try {
      final j = jsonDecode(body);
      return j is Map && j['ok'] == true;
    } catch (_) {
      return false;
    }
  } catch (_) {
    return false;
  } finally {
    client.close(force: true);
  }
}
