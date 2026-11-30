#!/usr/bin/env bash
# Build and install the fork (with key auth) on macOS, then create this Mac's viewer key.
# Prereqs installed automatically: Homebrew deps, rustup 1.81, Flutter 3.24.5, vcpkg, FRB codegen 1.80.1.
# Needs Xcode (App Store) + `xcode-select --install`. Takes ~30-60 min the first time.
set -euo pipefail
WORK="$HOME/rustdesk-build"
REPO="$WORK/rustdesk_fork"
mkdir -p "$WORK"; cd "$WORK"

xcode-select -p >/dev/null || { echo "Install Xcode, then run: xcode-select --install"; exit 1; }
# Flutter 3.24's macOS AOT snapshotter is x86_64-only; Apple Silicon needs Rosetta.
if [ "$(uname -m)" = arm64 ] && ! arch -x86_64 /usr/bin/true 2>/dev/null; then
  sudo softwareupdate --install-rosetta --agree-to-license
fi
command -v brew >/dev/null || /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
eval "$(/opt/homebrew/bin/brew shellenv 2>/dev/null || /usr/local/bin/brew shellenv)"
brew install -q nasm yasm cmake pkg-config llvm@15 cocoapods create-dmg git </dev/null

command -v rustup >/dev/null || curl -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none
source "$HOME/.cargo/env"

[ -d "$REPO" ] || git clone -b keyauth https://github.com/NatanFreeman/rustdesk_fork "$REPO"
cd "$REPO"; git fetch -q origin keyauth; git checkout -q keyauth; git reset -q --hard origin/keyauth
# The repo pins 1.75 (for 32-bit Sciter); upstream builds macOS with 1.81.
rustup toolchain install 1.81 --profile minimal --component rustfmt
rustup override set 1.81

if [ ! -x "$WORK/flutter/bin/flutter" ]; then
  arch=$(uname -m); [ "$arch" = arm64 ] && sfx=_arm64 || sfx=
  curl -fsSL -o /tmp/flutter.zip "https://storage.googleapis.com/flutter_infra_release/releases/stable/macos/flutter_macos${sfx}_3.24.5-stable.zip"
  unzip -q /tmp/flutter.zip -d "$WORK"
fi
export PATH="$WORK/flutter/bin:$HOME/.cargo/bin:$PATH"

if [ ! -x "$WORK/vcpkg/vcpkg" ]; then
  git clone -q https://github.com/microsoft/vcpkg "$WORK/vcpkg"
  (cd "$WORK/vcpkg" && git checkout -q 120deac3062162151622ca4860575a33844ba10b && ./bootstrap-vcpkg.sh -disableMetrics)
fi
export VCPKG_ROOT="$WORK/vcpkg"
"$VCPKG_ROOT/vcpkg" install --x-install-root="$VCPKG_ROOT/installed"

cargo install flutter_rust_bridge_codegen --version 1.80.1 --features uuid --locked
LLVM=$(brew --prefix llvm@15)
(cd flutter && flutter pub get)
flutter_rust_bridge_codegen --rust-input ./src/flutter_ffi.rs \
  --dart-output ./flutter/lib/generated_bridge.dart \
  --c-output ./flutter/macos/Runner/bridge_generated.h --llvm-path "$LLVM"
# The fork's Rust-side `Dart_Handle` alias (src/flutter_ffi.rs) leaks into the C header and clashes
# with the real typedef; drop the duplicate.
sed -i '' '/^typedef const void \*Dart_Handle;$/d' ./flutter/macos/Runner/bridge_generated.h
grep -c 'Dart_Handle;' ./flutter/macos/Runner/bridge_generated.h

MACOSX_DEPLOYMENT_TARGET=10.14 python3 ./build.py --flutter

APP="flutter/build/macos/Build/Products/Release/RustDesk.app"
[ -d "$APP" ] || { echo "Build finished but $APP is missing"; exit 1; }
osascript -e 'quit app "RustDesk"' 2>/dev/null || true
rm -rf /Applications/RustDesk.app
cp -R "$APP" /Applications/
xattr -cr /Applications/RustDesk.app
codesign --force --deep -s - /Applications/RustDesk.app

echo
echo "Installed /Applications/RustDesk.app. This Mac's public key (add it to the host's authorized_keys):"
/Applications/RustDesk.app/Contents/MacOS/RustDesk --keygen
