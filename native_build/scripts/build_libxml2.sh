#!/bin/bash
set -euo pipefail

ABI=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --abi)
      ABI="${2:-}"
      shift 2
      ;;
    *)
      echo "未知参数: $1" >&2
      exit 2
      ;;
  esac
done

if [[ "$ABI" != "arm64-v8a" && "$ABI" != "x86_64" ]]; then
  echo "用法: $0 --abi <arm64-v8a|x86_64>" >&2
  exit 2
fi

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
if [[ "$ABI" == "arm64-v8a" ]]; then
  source "$SCRIPT_DIR/env_setup.sh"
  EXPECTED_MACHINE="AArch64"
else
  source "$SCRIPT_DIR/env_setup_x86_64.sh"
  EXPECTED_MACHINE="Advanced Micro Devices X86-64"
fi

LIB_VER="2.14.6"
LIB_NAME="libxml2-$LIB_VER"
LIB_TAR="$LIB_NAME.tar.xz"
LIB_URL="https://download.gnome.org/sources/libxml2/2.14/$LIB_TAR"
EXPECTED_SHA="7ce458a0affeb83f0b55f1f4f9e0e55735dbfc1a9de124ee86fb4a66b597203a"

EXT_DIR="$PROJECT_ROOT/native_build/external"
ARCHIVE="$EXT_DIR/$LIB_TAR"
EXTRACTED_DIR="$EXT_DIR/$LIB_NAME"
WORK_DIR="/tmp/la-build-libxml2-$ABI"

mkdir -p "$EXT_DIR" "$INSTALL_DIR/lib" "$INSTALL_DIR/include"

check_archive() {
  [[ -f "$ARCHIVE" ]] || return 1
  local actual
  actual=$(sha256sum "$ARCHIVE" | awk '{print $1}')
  [[ "$actual" == "$EXPECTED_SHA" ]]
}

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR"
if [[ -d "$EXTRACTED_DIR" ]]; then
  echo "[INFO] 使用已解压源码目录: $EXTRACTED_DIR"
  cp -a "$EXTRACTED_DIR" "$WORK_DIR/$LIB_NAME"
else
  if ! check_archive; then
    echo "[INFO] 正在下载 $LIB_TAR ..."
    curl --fail --location --retry 2 --connect-timeout 20 -o "$ARCHIVE.tmp" "$LIB_URL"
    mv "$ARCHIVE.tmp" "$ARCHIVE"
  fi

  if ! check_archive; then
    echo "[ERROR] $LIB_TAR SHA-256 校验失败" >&2
    exit 1
  fi

  tar -xf "$ARCHIVE" -C "$WORK_DIR"
fi

SRC_DIR="$WORK_DIR/$LIB_NAME"
BUILD_DIR="$WORK_DIR/build"
mkdir -p "$BUILD_DIR"

# 使用随包静态 libz.a，防止链接到系统 zlib
cmake -G Ninja \
  -S "$SRC_DIR" \
  -B "$BUILD_DIR" \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI="$ABI" \
  -DANDROID_PLATFORM="android-$ANDROID_API" \
  -DCMAKE_INSTALL_PREFIX="$INSTALL_DIR" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DBUILD_SHARED_LIBS=OFF \
  -DLIBXML2_WITH_ZLIB=ON \
  -DZLIB_LIBRARY="$INSTALL_DIR/lib/libz.a" \
  -DZLIB_INCLUDE_DIR="$INSTALL_DIR/include" \
  -DLIBXML2_WITH_XPATH=ON \
  -DLIBXML2_WITH_TREE=ON \
  -DLIBXML2_WITH_VALID=ON \
  -DLIBXML2_WITH_SAX1=ON \
  -DLIBXML2_WITH_ICONV=OFF \
  -DLIBXML2_WITH_ICU=OFF \
  -DLIBXML2_WITH_LZMA=OFF \
  -DLIBXML2_WITH_PYTHON=OFF \
  -DLIBXML2_WITH_PROGRAMS=OFF \
  -DLIBXML2_WITH_TESTS=OFF \
  -DLIBXML2_WITH_HTTP=OFF \
  -DLIBXML2_WITH_FTP=OFF \
  -DLIBXML2_WITH_MODULES=OFF \
  -DLIBXML2_WITH_CATALOG=OFF \
  -DLIBXML2_WITH_DEBUG=OFF \
  -DLIBXML2_WITH_HTML=OFF

ninja -C "$BUILD_DIR"
ninja -C "$BUILD_DIR" install

LIB_OUT="$INSTALL_DIR/lib/libxml2.a"
if [[ ! -f "$LIB_OUT" ]]; then
  echo "[ERROR] 未生成 $LIB_OUT" >&2
  exit 1
fi
if [[ ! -f "$INSTALL_DIR/include/libxml2/libxml/xpath.h" || ! -f "$INSTALL_DIR/include/libxml2/libxml/xmlversion.h" ]]; then
  echo "[ERROR] 缺少 libxml2 头文件" >&2
  exit 1
fi

READELF="$TOOLCHAIN/llvm-readelf"
HEADERS=$("$READELF" --file-header --wide "$LIB_OUT")
if ! echo "$HEADERS" | grep -Fq "Class:                             ELF64"; then
  echo "[ERROR] $LIB_OUT 包含非 ELF64 成员" >&2
  exit 1
fi
if echo "$HEADERS" | grep -E "Machine:" | grep -Fvq "$EXPECTED_MACHINE"; then
  echo "[ERROR] $LIB_OUT 架构不匹配 ($EXPECTED_MACHINE)" >&2
  exit 1
fi
if echo "$HEADERS" | grep -E "Type:" | grep -Fvq "REL "; then
  echo "[ERROR] $LIB_OUT 包含非 REL 成员" >&2
  exit 1
fi

rm -rf "$WORK_DIR"
echo "[OK] $LIB_NAME ($ABI) 编译安装并审计通过: $LIB_OUT"
