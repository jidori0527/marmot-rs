import 'package:flutter_test/flutter_test.dart';
import 'package:yamabiko_rs/app_state.dart';

NodeConfig _node(int paths) => NodeConfig(
  id: 'n',
  name: 'n',
  server: 'example.com:443',
  password: 'p',
  sni: 'www.cloudflare.com',
  paths: paths,
);

void main() {
  test('auto profile caps paths by phone class', () {
    final s = AppState.instance;
    s.autoProfile = true;
    s.deviceProfile = const DeviceProfile(cores: 8, totalMemMb: 8192);
    expect(s.effectivePaths(_node(8)), 4);
    expect(s.effectivePaths(_node(1)), 1);

    s.deviceProfile = const DeviceProfile(cores: 4, totalMemMb: 4096);
    expect(s.effectivePaths(_node(8)), 2);

    s.deviceProfile = const DeviceProfile(
      cores: 8,
      totalMemMb: 8192,
      powerSave: true,
    );
    expect(s.effectivePaths(_node(8)), 1);

    s.autoProfile = false;
    expect(s.effectivePaths(_node(8)), 8);
  });
}
