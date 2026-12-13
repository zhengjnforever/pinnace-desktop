#!/bin/zsh
# Builds pinnace-ffi for the Apple apps into Host/Packages/PinnaceCore: a static library per platform (Mac, iPhone,
# iPhone simulator) in pinnace_ffiFFI.xcframework, and the Swift that calls it. Both are build output, not in git: run
# this after changing Host/Core, and before the first Xcode build of a fresh checkout.
# Run from anywhere: Core/ffi/build-apple.sh [debug]
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
# xcode-select may point at the Command Line Tools, which have no iOS SDK.
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
# The packages' own minimums, so the C in ring is built for them too.
export MACOSX_DEPLOYMENT_TARGET=15.0 IPHONEOS_DEPLOYMENT_TARGET=26.0

core=${0:A:h:h}
package=${core:h}/Packages/PinnaceCore
profile=${1:-release}
flags=()
if [[ $profile == release ]]; then flags=(--release); fi
generated=$(mktemp -d)
trap 'rm -rf $generated' EXIT
mkdir $generated/headers
cd $core

for target in aarch64-apple-darwin x86_64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim; do
  cargo build -p pinnace-ffi --target $target $flags
done

# An xcframework takes one library per platform, so the Mac's Apple silicon and Intel libraries are one universal file.
mkdir -p target/universal-apple-darwin/$profile
lipo -create -output target/universal-apple-darwin/$profile/libpinnace_ffi.a \
  target/aarch64-apple-darwin/$profile/libpinnace_ffi.a target/x86_64-apple-darwin/$profile/libpinnace_ffi.a
libraries=(-library target/universal-apple-darwin/$profile/libpinnace_ffi.a -headers $generated/headers)
for target in aarch64-apple-ios aarch64-apple-ios-sim; do
  libraries+=(-library target/$target/$profile/libpinnace_ffi.a -headers $generated/headers)
done

# The interface is read from the Mac's dynamic library; it is the same for every target.
cargo run -q -p pinnace-ffi --features bindgen --bin uniffi-bindgen -- generate \
  --library target/aarch64-apple-darwin/$profile/libpinnace_ffi.dylib --language swift --out-dir $generated
mv $generated/pinnace_ffiFFI.h $generated/headers/
mv $generated/pinnace_ffiFFI.modulemap $generated/headers/module.modulemap

rm -rf $package/pinnace_ffiFFI.xcframework
xcodebuild -create-xcframework -output $package/pinnace_ffiFFI.xcframework $libraries >/dev/null
# Beside the hand-written WireRect.swift, which the generated file calls.
mv $generated/pinnace_ffi.swift $package/Sources/PinnaceCore/PinnaceFFI.swift
echo "Built $package ($profile)."
