#!/usr/bin/env bash
# Build the Rust Android library for every ABI, install it into the Flutter
# project, and build the release APK. Usage: scripts/build-android-apk.sh 0.19.5 63
set -euo pipefail

VER="${1:?usage: $0 VERSION BUILD_NUMBER}"
CODE="${2:?usage: $0 VERSION BUILD_NUMBER}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FLUTTER_DIR="$ROOT/flutter/yamabiko_rs"
NDK="${ANDROID_NDK_HOME:-/opt/data/toolchain/android-sdk/ndk/28.2.13676358}"
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"

export RUSTUP_HOME=/opt/data/.rustup CARGO_HOME=/opt/data/.cargo
export PATH="/opt/data/.cargo/bin:/opt/data/toolchain/flutter/bin:$PATH"
export JAVA_HOME=/opt/data/toolchain/jdk17 ANDROID_HOME=/opt/data/toolchain/android-sdk

build() { # rust-target clang-prefix abi-dir
  local target="$1" clang="$2" abi="$3"
  local cc="$TOOLCHAIN/${clang}24-clang"
  local upper
  upper="$(echo "$target" | tr '[:lower:]-' '[:upper:]_')"
  export "CC_${target//-/_}=$cc"
  export "CARGO_TARGET_${upper}_LINKER=$cc"
  ( cd "$ROOT" && cargo build --release --target "$target" -p yamabiko-android )
  install -m 0755 "$ROOT/target/$target/release/libyamabiko_android.so" \
    "$FLUTTER_DIR/android/app/src/main/jniLibs/$abi/libyamabiko_android.so"
}

build aarch64-linux-android aarch64-linux-android arm64-v8a
build armv7-linux-androideabi armv7a-linux-androideabi armeabi-v7a
build x86_64-linux-android x86_64-linux-android x86_64

sed -i "s/^flutter.versionName=.*/flutter.versionName=$VER/" "$FLUTTER_DIR/android/local.properties"
# The app shows and compares its own version from this constant; a release
# built with --build-name alone would leave the "update available" banner stuck.
sed -i "s/^const String kAppVersionAndroid = .*/const String kAppVersionAndroid = \"$VER\";/" "$FLUTTER_DIR/lib/theme.dart"
sed -i "s/^flutter.versionCode=.*/flutter.versionCode=$CODE/" "$FLUTTER_DIR/android/local.properties"

( cd "$FLUTTER_DIR" && flutter build apk --release --build-name="$VER" --build-number="$CODE" )
OUT="$FLUTTER_DIR/build/app/outputs/flutter-apk/app-release.apk"
mkdir -p /opt/data/downloads
cp "$OUT" "/opt/data/downloads/yamabiko-rs-$VER.apk"
sha256sum "/opt/data/downloads/yamabiko-rs-$VER.apk"
