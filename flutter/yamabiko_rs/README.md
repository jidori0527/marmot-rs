# yamabiko_rs — the Rust core in a Flutter shell

UI for the Rust tunnel in `crates/yamabiko-android` (same applicationId
`dev.yamabiko.rust` as the bare `android/` shell at the repo root).
See the top-level README for screenshots and the milestone list.

- `lib/main.dart` — shell: four tabs 仪表盘 / 流量 / 节点 / 设置 on the shared
  liquid backdrop.
- `lib/app_state.dart` — one `ChangeNotifier`: nodes (SharedPreferences JSON),
  connection state, counters and speed history from the core's stats JSON.
- `lib/run_page.dart`, `traffic_page.dart`, `nodes_page.dart`,
  `node_edit_page.dart`, `settings_page.dart`, `design_page.dart` — pages.
- `lib/theme.dart`, `glass.dart`, `design.dart`, `widgets.dart` — the visual
  system (palettes, glass/flat material, design tokens, shared widgets).
- `lib/update.dart` — GitHub Releases check.
- `android/.../dev/yamabiko/rust/` — `MainActivity` (MethodChannel
  `yamabiko_rs`: startVpn / stopVpn / vpnActive / stats / openUrl),
  `YamabikoRustVpnService` (VpnService shell), `RustTunnel` (JNI).

The native library `libyamabiko_android.so` is built by cargo (see the root
README) and copied into `android/app/src/main/jniLibs/<abi>/`.
