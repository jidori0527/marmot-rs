import 'package:flutter_test/flutter_test.dart';
import 'package:yamabiko_rs/app_state.dart';

void main() {
  test('unknown link parameters survive parse → toLink → parse', () {
    const link =
        'tsubasa://abc123@example.com:15300?look=quic&paths=4'
        '&also=1.2.3.4:15300,5.6.7.8:15300&hello=browser#node';
    final a = NodeConfig.parseLink(link);
    expect(a, isNotNull);
    expect(a!.extra['also'], '1.2.3.4:15300,5.6.7.8:15300');
    expect(a.extra['hello'], 'browser');
    final b = NodeConfig.parseLink(a.toLink());
    expect(b, isNotNull);
    expect(b!.extra['also'], a.extra['also']);
    expect(b.extra['hello'], 'browser');
    expect(b.paths, 4);
    expect(b.look, 'quic');
  });

  test('json round trip keeps extra', () {
    final n = NodeConfig.parseLink(
      'tsubasa://abc123@example.com:15300?also=9.9.9.9:15300&hello=browser#n',
    )!;
    final m = NodeConfig.fromJson(n.toJson());
    expect(m, isNotNull);
    expect(m!.extra['also'], '9.9.9.9:15300');
    expect(m.extra['hello'], 'browser');
  });
}
