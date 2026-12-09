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
else
  source "$SCRIPT_DIR/env_setup_x86_64.sh"
fi

WIRESHARK_VER="5.0.0"
WIRESHARK_TAR="wireshark-$WIRESHARK_VER.tar.xz"
EXPECTED_SHA="59d896be406d75f1d2e43d461f9804ffcba6218242a8a1fd4bb2cfda3f1e2b8a"
EXPECTED_SIZE=60457276

ARCHIVE="$PROJECT_ROOT/native_build/external/$WIRESHARK_TAR"
EXTRACTED_DIR="$PROJECT_ROOT/native_build/external/wireshark-$WIRESHARK_VER"
PATCH_DIR="$PROJECT_ROOT/native_build/patches/wireshark-$WIRESHARK_VER"
WORK_DIR="/tmp/la-build-ws-$ABI"
SRC_DIR="$WORK_DIR/wireshark-$WIRESHARK_VER"
BUILD_DIR="$WORK_DIR/build"

for dep in libglib-2.0.so libgmodule-2.0.so libgthread-2.0.so libgcrypt.so libgpg-error.so libcares.so libpcre2-8.a libz.a libxml2.a; do
  if [[ ! -f "$INSTALL_DIR/lib/$dep" ]]; then
    echo "[ERROR] 缺少前置依赖库: $INSTALL_DIR/lib/$dep" >&2
    exit 1
  fi
done

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR"
if [[ -d "$EXTRACTED_DIR" ]]; then
  echo "[INFO] 使用已解压源码目录: $EXTRACTED_DIR"
  cp -a "$EXTRACTED_DIR" "$SRC_DIR"
else
  if [[ ! -f "$ARCHIVE" ]]; then
    echo "[ERROR] 缺少源码归档: $ARCHIVE" >&2
    exit 1
  fi
  ACTUAL_SIZE=$(stat -c%s "$ARCHIVE")
  ACTUAL_SHA=$(sha256sum "$ARCHIVE" | awk '{print $1}')
  if [[ "$ACTUAL_SIZE" != "$EXPECTED_SIZE" || "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
    echo "[ERROR] $WIRESHARK_TAR 大小或 SHA-256 校验失败" >&2
    exit 1
  fi

  echo "[INFO] 解压 $WIRESHARK_TAR ($ABI) 到 $WORK_DIR ..."
  tar -xf "$ARCHIVE" -C "$WORK_DIR"
fi

apply_patch_idempotent() {
  local patch_file="$1"
  if command -v patch >/dev/null 2>&1; then
    if patch -d "$SRC_DIR" -p1 --dry-run -R -s -i "$patch_file" >/dev/null 2>&1; then
      echo "[INFO] 补丁已应用: $(basename "$patch_file")"
    else
      patch -d "$SRC_DIR" -p1 -i "$patch_file"
      echo "[INFO] 已应用补丁: $(basename "$patch_file")"
    fi
  elif git -C "$SRC_DIR" apply --check --reverse "$patch_file" >/dev/null 2>&1; then
    echo "[INFO] 补丁已应用: $(basename "$patch_file")"
  else
    git -C "$SRC_DIR" apply "$patch_file"
    echo "[INFO] 已应用补丁: $(basename "$patch_file")"
  fi
}

apply_patch_idempotent "$PATCH_DIR/use-lemon-bundled-lempar.patch"
apply_patch_idempotent "$PATCH_DIR/ws-pipe-no-getdtablesize.patch"

echo "[INFO] 编译宿主 lemon 工具..."
LEMON_BIN="$INSTALL_DIR/bin/lemon"
mkdir -p "$INSTALL_DIR/bin"
gcc -O2 -o "$LEMON_BIN" "$SRC_DIR/tools/lemon/lemon.c"

echo "[INFO] 清理旧版 Wireshark 安装产物..."
rm -rf "$INSTALL_DIR/include/wireshark" "$INSTALL_DIR/share/wireshark"
rm -f "$INSTALL_DIR/lib/libwireshark.so"* "$INSTALL_DIR/lib/libwiretap.so"* "$INSTALL_DIR/lib/libwsutil.so"*

echo "[INFO] 配置 Wireshark $WIRESHARK_VER CMake ($ABI)..."
mkdir -p "$BUILD_DIR"
cmake -G Ninja \
  -S "$SRC_DIR" \
  -B "$BUILD_DIR" \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI="$ABI" \
  -DANDROID_PLATFORM="android-$ANDROID_API" \
  -DCMAKE_INSTALL_PREFIX="$INSTALL_DIR" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$INSTALL_DIR" \
  -DCMAKE_SHARED_LINKER_FLAGS="-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384" \
  -DCMAKE_EXE_LINKER_FLAGS="-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384" \
  \
  -DBUILD_wireshark=OFF \
  -DBUILD_stratoshark=OFF \
  -DBUILD_tshark=OFF \
  -DBUILD_strato=OFF \
  -DBUILD_tfshark=OFF \
  -DBUILD_rawshark=OFF \
  -DBUILD_dumpcap=OFF \
  -DBUILD_text2pcap=OFF \
  -DBUILD_mergecap=OFF \
  -DBUILD_reordercap=OFF \
  -DBUILD_editcap=OFF \
  -DBUILD_capinfos=OFF \
  -DBUILD_captype=OFF \
  -DBUILD_randpkt=OFF \
  -DBUILD_dftest=OFF \
  -DBUILD_dcerpcidl2wrs=OFF \
  -DBUILD_androiddump=OFF \
  -DBUILD_sshdump=OFF \
  -DBUILD_ciscodump=OFF \
  -DBUILD_dpauxmon=OFF \
  -DBUILD_randpktdump=OFF \
  -DBUILD_wifidump=OFF \
  -DBUILD_etwdump=OFF \
  -DBUILD_sdjournal=OFF \
  -DBUILD_udpdump=OFF \
  -DBUILD_sharkd=OFF \
  -DBUILD_mmdbresolve=OFF \
  -DBUILD_fuzzshark=OFF \
  \
  -DENABLE_ZLIB=ON \
  -DENABLE_ZLIBNG=OFF \
  -DENABLE_XXHASH=OFF \
  -DENABLE_MINIZIP=OFF \
  -DENABLE_MINIZIPNG=OFF \
  -DENABLE_LZ4=OFF \
  -DENABLE_BROTLI=OFF \
  -DENABLE_SNAPPY=OFF \
  -DENABLE_ZSTD=OFF \
  -DENABLE_NGHTTP2=OFF \
  -DENABLE_NGHTTP3=OFF \
  -DENABLE_LUA=OFF \
  -DENABLE_SMI=OFF \
  -DENABLE_GNUTLS=OFF \
  -DENABLE_PKCS11=OFF \
  -DENABLE_CAP=OFF \
  -DENABLE_NETLINK=OFF \
  -DENABLE_KERBEROS=OFF \
  -DENABLE_SBC=OFF \
  -DENABLE_SPANDSP=OFF \
  -DENABLE_BCG729=OFF \
  -DENABLE_AMRNB=OFF \
  -DENABLE_AMRWB=OFF \
  -DENABLE_ILBC=OFF \
  -DENABLE_OPUS=OFF \
  -DENABLE_SINSP=OFF \
  -DENABLE_CPUINFO=OFF \
  -DENABLE_PCAP=OFF \
  -DENABLE_PLUGINS=OFF \
  -DENABLE_SOFTWARE_UPDATE=OFF \
  -DENABLE_CHECKHF_CONFLICT=OFF \
  \
  -DHAVE_C99_VSNPRINTF=ON \
  -DHAVE_C99_VSNPRINTF_EXITCODE=0 \
  -DLEMON_EXECUTABLE="$LEMON_BIN" \
  \
  -DGLIB2_FOUND=ON \
  -DGLIB2_LIBRARY="$INSTALL_DIR/lib/libglib-2.0.so" \
  -DGLIB2_MAIN_INCLUDE_DIR="$INSTALL_DIR/include/glib-2.0" \
  -DGLIB2_INTERNAL_INCLUDE_DIR="$INSTALL_DIR/lib/glib-2.0/include" \
  -DGMODULE2_LIBRARY="$INSTALL_DIR/lib/libgmodule-2.0.so" \
  -DGMODULE2_INCLUDE_DIR="$INSTALL_DIR/include/glib-2.0" \
  -DGTHREAD2_LIBRARY="$INSTALL_DIR/lib/libgthread-2.0.so" \
  -DGTHREAD2_INCLUDE_DIR="$INSTALL_DIR/include/glib-2.0" \
  -DGCRYPT_LIBRARY="$INSTALL_DIR/lib/libgcrypt.so" \
  -DGCRYPT_INCLUDE_DIR="$INSTALL_DIR/include" \
  -DGCRYPT_ERROR_LIBRARY="$INSTALL_DIR/lib/libgpg-error.so" \
  -DCARES_LIBRARY="$INSTALL_DIR/lib/libcares.so" \
  -DCARES_INCLUDE_DIR="$INSTALL_DIR/include" \
  -DPCRE2_LIBRARY="$INSTALL_DIR/lib/libpcre2-8.a" \
  -DPCRE2_INCLUDE_DIR="$INSTALL_DIR/include" \
  -DZLIB_LIBRARY="$INSTALL_DIR/lib/libz.a" \
  -DZLIB_INCLUDE_DIR="$INSTALL_DIR/include" \
  -DLIBXML2_LIBRARY="$INSTALL_DIR/lib/libxml2.a" \
  -DLIBXML2_INCLUDE_DIR="$INSTALL_DIR/include/libxml2"

echo "[INFO] 编译 wsutil, wiretap, epan ($ABI)..."
ninja -C "$BUILD_DIR" wsutil wiretap epan

echo "[INFO] 安装 Wireshark $WIRESHARK_VER ($ABI)..."
ninja -C "$BUILD_DIR" install
cmake --install "$BUILD_DIR" --component Development
install -Dm644 "$SRC_DIR/epan/dissectors/packet-rlc-lte.h" \
  "$INSTALL_DIR/include/wireshark/epan/dissectors/packet-rlc-lte.h"

for base in libwsutil.so libwiretap.so libwireshark.so; do
  if [[ -L "$INSTALL_DIR/lib/$base" ]]; then
    real=$(readlink -f "$INSTALL_DIR/lib/$base")
    rm -f "$INSTALL_DIR/lib/$base"
    mv "$real" "$INSTALL_DIR/lib/$base"
  fi
  rm -f "$INSTALL_DIR/lib/$base".*
  if [[ ! -f "$INSTALL_DIR/lib/$base" ]]; then
    echo "[ERROR] 缺少安装输出: $INSTALL_DIR/lib/$base" >&2
    exit 1
  fi
done

echo "[OK] Wireshark $WIRESHARK_VER ($ABI) 编译安装完成:"
ls -lh "$INSTALL_DIR/lib/libwsutil.so" "$INSTALL_DIR/lib/libwiretap.so" "$INSTALL_DIR/lib/libwireshark.so"
