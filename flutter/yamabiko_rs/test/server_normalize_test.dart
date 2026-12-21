import 'package:flutter_test/flutter_test.dart';
import 'package:yamabiko_rs/app_state.dart';

void main() {
  test('normalizeServer fills the default port and brackets IPv6', () {
    expect(NodeConfig.normalizeServer('144.225.43.105'), '144.225.43.105:15300');
    expect(NodeConfig.normalizeServer('example.com'), 'example.com:15300');
    expect(NodeConfig.normalizeServer('example.com:15301'), 'example.com:15301');
    expect(NodeConfig.normalizeServer('2001:db8::1'), '[2001:db8::1]:15300');
    expect(
      NodeConfig.normalizeServer('[2001:db8::1]:15301'),
      '[2001:db8::1]:15301',
    );
    expect(NodeConfig.normalizeServer('host:70000'), isNull);
    expect(NodeConfig.normalizeServer('host:abc'), isNull);
    expect(NodeConfig.normalizeServer(''), isNull);
  });
}
