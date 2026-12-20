# yamabiko_rs — the Rust core in a Flutter shell

UI for the Rust tunnel in `crates/yamabiko-android` (same applicationId
`dev.yamabiko.rust` as the bare `android/` shell at the repo root).

- `lib/` — dashboard + settings, sharing the visual system (`theme.dart`,
  `glass.dart`, `design.dart`, `widgets.dart`) with the previous Flutter app.
- `lib/app_state.dart` — one `ChangeNotifier`: node settings in
  SharedPreferences, connection state, counters from the core.
- `android/.../dev/yamabiko/rust/` — `MainActivity` (MethodChannel
  `yamabiko_rs`), `YamabikoRustVpnService` (VpnService shell),
  `RustTunnel` (JNI: `nativeStart` / `nativeStop` / `nativeStats`).

The native library `libyamabiko_android.so` is built by cargo (see the root
README) and copied into `android/app/src/main/jniLibs/<abi>/`.
