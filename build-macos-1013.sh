#!/usr/bin/env bash
# ==============================================================================
# 在 macOS 10.13+ 上构建「夸克网盘极简版 Electron 套壳」可运行程序。
#
# 产物：dist-electron/夸克网盘极简版-darwin-x64/夸克网盘极简版.app
#       dist-electron/QuarkDriveLite-1.2.0-macOS-x64.zip
#
# 依赖：Rust stable、Node.js、网络（首次会下载 Electron 26 二进制）。
#
# 用法：
#   chmod +x build-macos-1013.sh
#   ./build-macos-1013.sh              # 构建 x64（10.13 兼容）
#   MACOS_ARCH=arm64 ./build-macos-1013.sh   # 可选：Apple Silicon 原生
# ==============================================================================
set -euo pipefail

cd "$(dirname "$0")"

TARGET_ARCH="${MACOS_ARCH:-x64}"
DEPLOY_TARGET="10.13"
RUST_TARGET=""
case "$TARGET_ARCH" in
  x64)   RUST_TARGET="x86_64-apple-darwin" ;;
  arm64) RUST_TARGET="aarch64-apple-darwin" ;;
  *) echo "不支持的架构: $TARGET_ARCH"; exit 1 ;;
esac

echo "==> [1/5] 检查工具链"
command -v cargo >/dev/null || { echo "缺少 cargo，请先安装 Rust"; exit 1; }
command -v node >/dev/null || { echo "缺少 node"; exit 1; }
rustup target add "$RUST_TARGET" 2>/dev/null || true

echo "==> [2/5] 编译 headless quark-bridge（部署目标 macOS $DEPLOY_TARGET）"
# LSMinimumSystemVersion / MACOSX_DEPLOYMENT_TARGET 均指向 10.13，
# 保证二进制的 load command 允许在 10.13 上加载。
MACOSX_DEPLOYMENT_TARGET="$DEPLOY_TARGET" \
  cargo build --release -p quark-bridge --target "$RUST_TARGET" --locked
BIN="target/$RUST_TARGET/release/quark-bridge"
test -x "$BIN" || { echo "未找到 bridge 二进制: $BIN"; exit 1; }
cp "$BIN" electron/bin/quark-bridge
chmod +x electron/bin/quark-bridge
echo "    bridge: $(file electron/bin/quark-bridge)"
# 确认部署目标写进了 Mach-O
otool -l electron/bin/quark-bridge | grep -A2 LC_BUILD_VERSION | grep -i minos || \
  otool -l electron/bin/quark-bridge | grep -A2 LC_VERSION_MIN_MACOSX | grep -i version || true

echo "==> [3/5] 安装 Electron 26（最后一个支持 10.13 的版本）与打包工具"
cd electron
npm install --no-audit --no-fund
cd ..

echo "==> [4/5] 打包 .app"
cd electron
if [ "$TARGET_ARCH" = "arm64" ]; then
  npm run pack:mac-arm64
else
  npm run pack:mac
fi
cd ..

APP_DIR="dist-electron/夸克网盘极简版-darwin-$TARGET_ARCH/夸克网盘极简版.app"
test -d "$APP_DIR" || { echo "打包失败，未找到 $APP_DIR"; exit 1; }

echo "==> [5/5] 验证架构 / 签名 / 打 ZIP"
# 校验二进制架构
APP_BIN="$APP_DIR/Contents/MacOS/夸克网盘极简版"
test "$(lipo -archs "$APP_BIN" | tr -d ' ')" = "$( [ "$TARGET_ARCH" = x64 ] && echo x86_64 || echo arm64 )" || {
  echo "主程序架构不符"; exit 1;
}
test -x "$APP_DIR/Contents/Resources/quark-bridge" || {
  echo "bridge 未打进 app"; exit 1;
}
# ad-hoc 签名（本地运行需要；不含 Developer ID / 公证）
codesign --force --deep --sign - "$APP_DIR" || echo "警告: ad-hoc 签名失败" >&2
codesign --verify --deep --strict "$APP_DIR" || echo "警告: 签名验证未通过" >&2

VERSION="1.2.0"
APPLE="夸克网盘极简版-darwin-$TARGET_ARCH"
ditto -c -k --keepParent "dist-electron/$APPLE" "dist-electron/QuarkDriveLite-$VERSION-macOS-$TARGET_ARCH.zip"
shasum -a 256 "dist-electron/QuarkDriveLite-$VERSION-macOS-$TARGET_ARCH.zip"

echo ""
echo "✅ 构建完成："
echo "   $APP_DIR"
echo "   dist-electron/QuarkDriveLite-$VERSION-macOS-$TARGET_ARCH.zip"
echo ""
echo "在 10.13 上首次打开若提示「无法验证开发者」，执行："
echo "   xattr -dr com.apple.quarantine \"$APP_DIR\""
