#!/usr/bin/env bash
# Build libtorvpn.so for Android and assemble the APK.
#
# Requirements (once):
#   rustup target add aarch64-linux-android armv7-linux-androideabi \
#     x86_64-linux-android i686-linux-android
#   cargo install cargo-ndk
#   export ANDROID_NDK_HOME=/path/to/android-ndk
#   export JAVA_HOME=/path/to/jdk-17
#
# Then: ./build.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"

: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to your Android NDK directory}"

echo "==> Rust cdylib (arm64-v8a, armeabi-v7a, x86_64, x86)"
cd "$HERE/rust"
cargo ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -t x86 \
  -o "$HERE/android/app/src/main/jniLibs" \
  build --release --lib

echo "==> APK"
cd "$HERE/android"
if [ -x ./gradlew ]; then
  ./gradlew assembleRelease
else
  gradle assembleRelease
fi

echo "APK: $HERE/android/app/build/outputs/apk/release/app-release.apk (or app-release-unsigned.apk if no keystore.properties)"
