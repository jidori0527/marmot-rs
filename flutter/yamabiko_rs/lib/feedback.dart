// In-app feedback and error reports. The endpoint is a Cloudflare Worker
// that forwards to the maintainer's Telegram; the token never ships in the APK.
import 'dart:convert';
import 'dart:io';

const String kFeedbackEndpoint =
    'https://feedback.1122275.xyz/feedback';

/// POST one feedback / crash / connection-error report. Never throws.
Future<bool> sendFeedback({
  required String kind,
  required String message,
  String logs = '',
  String meta = '',
}) async {
  final platformKind = '$kind-${Platform.isIOS ? 'ios' : 'android'}';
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
