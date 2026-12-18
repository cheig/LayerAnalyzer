# libilbc

LayerAnalyzer 内嵌的 **libilbc**（WebRTC 的 iLBC 编解码器，RFC 3952），由执行卡
RTP4-NAT-08 引入，给同卡的 iLBC 音频解码器（`layanalyzer/rtp/codecs/ILBC.cpp`）用。

本目录**不是**完整的 WebRTC 源码树，也没有 GN/Ninja 构建；它是三棵上游目录的裁剪
副本，加上**六个手写 shim 头文件**（上游期望的 `rtc_base/` 与 `absl/` 头文件在这里
不存在）。被保留的上游源码**未修改一行**。

与 bcg729（RTP4-BLD-02）的目录格式一致；与 spandsp-lite（RTP4-BLD-01）一样是"只
保留真正用到的文件"，但裁剪依据记录在 §3。

---

## 1. 来源

| 项 | 值 |
|---|---|
| 上游 | `https://chromium.googlesource.com/external/webrtc` |
| 固定 commit | `e99f6879f6ae1c8c53f9ce7024abb33ce3173795`（`refs/heads/main` 当时指向的提交） |
| 许可证 | **3-clause BSD**（`COPYING`，见 §6） |

三棵目录分别用 gitiles 的 archive 端点下载，每个都是一棵目录打成的 tar.gz：

| 目录 | URL（`<SHA>` = 上面的 commit） | 大小 | SHA-256 |
|---|---:|---:|---|
| `modules/audio_coding/codecs/ilbc/` | `https://chromium.googlesource.com/external/webrtc/+archive/<SHA>/modules/audio_coding/codecs/ilbc.tar.gz` | 84,882 字节 | `db0adb99584e42f0edb457af3609353426cbb4ef8c15b3a319c5092899732cb7` |
| `common_audio/signal_processing/` | `https://chromium.googlesource.com/external/webrtc/+archive/<SHA>/common_audio/signal_processing.tar.gz` | 69,839 字节 | `cb941c97596646b14596c8625c7902f50f31e7581ac18d5631d6adfe793b98cc` |
| `common_audio/third_party/spl_sqrt_floor/` | `https://chromium.googlesource.com/external/webrtc/+archive/<SHA>/common_audio/third_party/spl_sqrt_floor.tar.gz` | 3,269 字节 | `1e5536b323ba2694628629ce2cca8082b45d02a46b740564fde69cf4c14b0e22` |

`COPYING` 来自同一 commit 的仓库根 `LICENSE`（gitiles 的 `?format=TEXT` 返回 base64，
解码后 1,511 字节，SHA-256 `ab00a482b6a3902e40211b43c5d0441962ea99b6cc7c25c0f243fa270b78d482`）。
上游把这份文本叫 `LICENSE`；执行卡要求文件名是 `COPYING`，这里按卡改名，**内容一字未动**。

复现方式（需要 HTTP 代理时给 curl 加 `-x <proxy>`）：

```bash
SHA=e99f6879f6ae1c8c53f9ce7024abb33ce3173795
for p in modules/audio_coding/codecs/ilbc common_audio/signal_processing \
         common_audio/third_party/spl_sqrt_floor; do
  curl -sSL -o "$(basename "$p").tar.gz" \
    "https://chromium.googlesource.com/external/webrtc/+archive/$SHA/$p.tar.gz"
  sha256sum "$(basename "$p").tar.gz"
done
curl -sSL "https://chromium.googlesource.com/external/webrtc/+/$SHA/LICENSE?format=TEXT" \
  | base64 -d > COPYING
```

> gitiles 的 archive 端点**按请求的目录为根**打包（tar 里的路径是 `abs_quant.c`，
> 不是 `modules/audio_coding/codecs/ilbc/abs_quant.c`），所以三棵树解出来是平铺的，
> 落到本目录时才按仓库相对路径摆回原位。

---

## 2. 目录内容

```
modules/audio_coding/codecs/ilbc/*.c           <- 上游同目录          （69 个，全部）
modules/audio_coding/codecs/ilbc/*.h           <- 上游同目录          （70 个，见 §3）
common_audio/signal_processing/*.c             <- 上游同目录          （13 个，见 §3）
common_audio/signal_processing/*.cc            <- 上游同目录          （1 个：dot_product_with_scale.cc）
common_audio/signal_processing/*.h             <- 上游同目录          （1 个：dot_product_with_scale.h）
common_audio/signal_processing/include/*.h     <- 上游 include/ 同目录 （4 个，见 §3）
common_audio/third_party/spl_sqrt_floor/*.{c,h} <- 上游同目录         （2 个）
common_audio/third_party/spl_sqrt_floor/LICENSE <- 上游同目录         （见 §6）

rtc_base/system/arch.h                         <- 手写 shim（§5）
rtc_base/system/compile_assert_c.h             <- 手写 shim（§5）
rtc_base/sanitizer.h                           <- 手写 shim（§5）
rtc_base/checks.h                              <- 手写 shim（§5）
rtc_base/numerics/safe_conversions.h           <- 手写 shim（§5）
absl/base/attributes.h                         <- 手写 shim（§5）

COPYING                                        <- 上游根 LICENSE 原文（§6）
README.md                                      <- 本文件
```

合计 169 个文件：162 个上游文件（其中 84 个参与编译）+ 6 个 shim + 本文件（`README.md`）。

**包含根就是这个目录本身**（CMake 里 `target_include_directories(ilibc PUBLIC
third_party/libilbc)`）。上游源码互相按**仓库相对路径**引用：

```c
#include "modules/audio_coding/codecs/ilbc/defines.h"
#include "common_audio/signal_processing/include/signal_processing_library.h"
#include "common_audio/third_party/spl_sqrt_floor/spl_sqrt_floor.h"
```

把包含根设在这里，这些路径就原样解析，**一行上游代码都不用改**。

---

## 3. 裁剪清单

裁剪依据是**符号可达性**，不是"看起来像解码器"：从 `WebRtcIlbcfix_DecoderCreate`
/ `WebRtcIlbcfix_DecoderInit` / `WebRtcIlbcfix_Decode` / `WebRtcIlbcfix_DecoderFree`
四个入口出发，在三棵树编译出的目标文件集合上做闭包；外部引用只剩 libc 的
`malloc/free/memcpy/memmove/abort` 和一个需要单独处理的符号（见下）。

**保留——84 个要编译的源文件**

| 来源 | 数量 | 说明 |
|---|---:|---|
| `modules/audio_coding/codecs/ilbc/*.c` | **69（全部）** | 见 §3.1：为什么一个都删不掉 |
| `common_audio/signal_processing/*.c` | 13 | `auto_correlation`、`copy_set_operations`、`cross_correlation`、`division_operations`、`downsample_fast`、`filter_ar_fast_q12`、`filter_ma_fast_q12`、`ilbc_specific_functions`、`levinson_durbin`、`min_max_operations`、`spl_init`、`spl_inl`、`vector_scaling_operations` |
| `common_audio/signal_processing/*.cc` | 1 | `dot_product_with_scale.cc`，见 §3.2 |
| `common_audio/third_party/spl_sqrt_floor/*.c` | 1 | `spl_sqrt_floor.c`（`WebRtcSpl_SqrtFloor`，`smooth.c` / `enhancer_interface.c` 调用） |

### 3.1 为什么 ilbc 的 69 个 `.c` 一个都删不掉

本卡只需要**解码器**，但上游把编解码两套 API 放在**同一个翻译单元** `ilbc.c` 里：
它既定义 `WebRtcIlbcfix_DecoderCreate/Init/Decode/Free`，也定义
`WebRtcIlbcfix_EncoderCreate/Init/Encode` 和 `WebRtcIlbcfix_DecodePlc` /
`WebRtcIlbcfix_NetEqPlc`。静态库的链接器一旦为了 `WebRtcIlbcfix_Decode` 抽出
`ilbc.o`，就必须解析 `ilbc.o` 的**全部**未定义符号，于是
`WebRtcIlbcfix_EncodeImpl` 这条链上的每一个文件（`encode`、`lpc_encode`、
`cb_search`、`state_search`、`lsf_*_enc`、`pack_bits`、`index_conv_enc` …）都被拉进来。

文件粒度上无法只留解码器——除非改上游 `ilbc.c`（禁止）。所以 69 个全留。这不是
"图省事"，`DecodePlc` / `NetEqPlc` 也确实在 `ilbc.o` 里，删任何一个文件都会在链接期
报 undefined reference。

### 3.2 `dot_product_with_scale.cc`：唯一必须保留的 `.cc`

执行卡要求跳过 C++ 的 `.cc`，一般是对的（`audio_decoder_ilbc.cc` /
`audio_encoder_ilbc.cc` 依赖 WebRTC 的 `api/` 树和 absl，确实不能带）。但
`WebRtcSpl_DotProductWithScale` 是**解码器主路径**要用的：`do_plc.c`、`smooth.c`、
`xcorr_coef.c`、`enhancer_interface.c`、`frame_classify.c`、`comp_corr.c`、
`cb_mem_energy*.c`、`augmented_cb_corr.c` 等十几处调用它，而它**只**定义在这个 `.cc`
里，C 侧没有等价实现。所以这一个 `.cc` 必须编，并且按 C++ 编译（CMake 会因为扩展名
自动选 C++ 编译器；host 工程本来就是 `LANGUAGES C CXX`）。

它唯一的额外依赖是 `rtc_base/numerics/safe_conversions.h` 的
`rtc::saturated_cast<int32_t>`，由 §5 的 shim 提供。

### 3.3 删除（上游有、这里不带）

| 目录 | 数量 | 内容 | 原因 |
|---|---:|---|---|
| `ilbc/` | 2 | `audio_decoder_ilbc.{cc,h}`、`audio_encoder_ilbc.{cc,h}` | C++ 包装层，依赖 WebRTC `api/` 树与 absl；解码器走 `ilbc.h` 的 C API（Wireshark 的插件也走这条路） |
| `ilbc/` | 1 | `complexityMeasures.m` | Objective-C，与构建无关 |
| `ilbc/` | 1 | `ilbc_unittest.cc` | 上游单测，依赖 gtest |
| `ilbc/test/` | 4 | `iLBC_test.c`、`iLBC_testLib.c`、`iLBC_testprogram.c`、`empty.cc` | 上游独立测试工程（有自己的 `main()`），不参与 App 链接 |
| `signal_processing/` | 30 | 见 §3.4 | 解码器路径不可达 |
| `signal_processing/` | 3 | `complex_fft_tables.h`、`resample_by_2_internal.h`、`include/real_fft.h` | 只被上面那 30 个 `.c` 引用 |
| `signal_processing/` | 2 | `complex_bit_reverse_arm.S`、`filter_ar_fast_q12_armv7.S` | 汇编，只有在设了 `WEBRTC_ARCH_ARM_V7`（本构建刻意不设，见 §4.1）时才走 |
| `signal_processing/` | 2 | `real_fft_unittest.cc`、`signal_processing_unittest.cc` | 上游单测，依赖 gtest |
| `spl_sqrt_floor/` | 2 | `spl_sqrt_floor_arm.S`、`spl_sqrt_floor_mips.c` | ARM/MIPS 汇编与专用 C，同 §4.1 |
| `spl_sqrt_floor/` | 2 | `BUILD.gn`、`README.chromium` | GN 构建与 Chromium 打包元数据 |

### 3.4 那 30 个不可达的 `signal_processing/*.c`

`auto_corr_to_refl_coef`、`complex_bit_reverse`、`complex_bit_reverse_mips`、
`complex_fft`、`complex_fft_mips`、`cross_correlation_mips`、
`cross_correlation_neon`、`downsample_fast_mips`、`downsample_fast_neon`、`energy`、
`filter_ar`、`filter_ar_fast_q12_mips`、`get_hanning_window`、`get_scaling_square`、
`lpc_to_refl_coef`、`min_max_operations_mips`、`min_max_operations_neon`、
`randomization_functions`、`real_fft`、`refl_coef_to_lpc`、`resample`、
`resample_48khz`、`resample_by_2`、`resample_by_2_internal`、`resample_by_2_mips`、
`resample_fractional`、`spl_sqrt`、`splitting_filter`、
`sqrt_of_one_minus_x_squared`、`vector_scaling_operations_mips`。

注意其中 `spl_sqrt.c`（`WebRtcSpl_Sqrt`）也不可达：iLBC 用的是
`WebRtcSpl_SqrtFloor`（在 `spl_sqrt_floor.c` 里），两者不是同一个函数。
`*_neon.c` / `*_mips.c` 则是因为 `WEBRTC_HAS_NEON` / `MIPS32_LE` 都不定义。

### 3.5 一个不能靠可达性发现的特例：`spl_inl.c`

`spl_inl.c` 定义 `kWebRtcSpl_CountLeadingZeros32_Table`。在 **GCC/clang** 下
`spl_inl.h` 的 `WebRtcSpl_CountLeadingZeros32/64` 走 `__builtin_clz`，这个表**从不
被引用**，可达性分析（在 gcc 下做的）因此把 `spl_inl.c` 判为不可达。

但 **MSVC 不定义 `__GNUC__`**，它走的是 `WebRtcSpl_CountLeadingZeros32_NotBuiltin()`
那条分支，于是**必须**有这张表。host 单测默认就是用 MSVC 编译的，所以 `spl_inl.c`
**保留在编译列表里**，尽管 gcc/clang 的链接器根本不需要它。

`__GNUC__` 是整棵树里**唯一**一处会改变符号引用的编译器分支（已在
`spl_inl.h`、`spl_inl.c` 与所有保留的 `.c` 里逐处核对）；其它 `#if` 分支只区分
NEON/MIPS/ARMv7，而那些宏本构建全都不定义。

---

## 4. 构建方式

### 4.1 架构与 SIMD：**全部留空**

`rtc_base/system/arch.h` 是手写的，并且**刻意什么都不定义**——`WEBRTC_HAS_NEON`、
`WEBRTC_ARCH_ARM_V7`、`WEBRTC_ARCH_ARM64`、x86 的 SSE2 选择、`WEBRTC_ARCH_BIG_ENDIAN`
统统不定义。后果是：

- `common_audio/signal_processing` 的两条 SIMD 路径（NEON 与 MIPS DSP）都不选，
  `spl_inl.h` 走 `__builtin_clz` / 表格查表，`min_max_operations.c`、`spl_init.c`
  走 C 版本，`*_neon.c` / `*_mips.c` / `*.S` 都不需要；
- Android 的两个 ABI（arm64-v8a、x86_64）与 MSVC/clang/g++ 的 host 构建走**同一份
  便携 C 代码**，没有内联汇编、没有 intrinsics。

这正是 spandsp 子集（RTP4-BLD-01）做过的取舍：iLBC 解码不是性能瓶颈，而
inline asm 是这里唯一无法在开发机上验证的风险面。**代价**是 arm64 上少了几处 NEON
加速，换来三种工具链上行为一致、可单测。

### 4.2 Android（NDK r27 / clang，arm64-v8a 与 x86_64）

由 `app/src/main/cpp/CMakeLists.txt` 编译成静态库 `ilibc`，整体放在 CMake 选项
`LAYANALYZER_ENABLE_ILBC` 后面（**默认 OFF**）：

```cmake
option(LAYANALYZER_ENABLE_ILBC "Build the iLBC decoder (BSD-3)" OFF)
if(LAYANALYZER_ENABLE_ILBC)
    add_library(ilibc STATIC <84 个源文件>)
    target_include_directories(ilibc PUBLIC third_party/libilbc)
    set_target_properties(ilibc PROPERTIES
        POSITION_INDEPENDENT_CODE ON
        C_STANDARD 99 C_STANDARD_REQUIRED ON
        CXX_STANDARD 14 CXX_STANDARD_REQUIRED ON)
    target_compile_options(ilibc PRIVATE -w)          # MSVC: /W0
    target_link_libraries(${CMAKE_PROJECT_NAME} ilibc)
    target_compile_definitions(${CMAKE_PROJECT_NAME} PRIVATE LAYANALYZER_ENABLE_ILBC=1)
endif()
```

它是 `STATIC` + `POSITION_INDEPENDENT_CODE`，链接进 `liblayanalyzer.so`，**不新增
`.so`**，因此 ABI 数量和 16 KB 页对齐都不受影响。

`LAYANALYZER_ENABLE_ILBC=1` 加在**主库**的编译单元上，`ILBC.cpp` 与
`RtpDecoderFactory.cpp` 用它做 `#ifdef`；开关关闭时这个宏**不存在**（不是 0）。

Gradle 侧由 `app/build.gradle.kts` 的 `externalNativeBuild.cmake.arguments` 传入
`-DLAYANALYZER_ENABLE_ILBC=ON|OFF`，由 Gradle 属性 `layanalyzerEnableIlbc` 控制
（`-PlayanalyzerEnableIlbc=true` 打开；默认 `false` ⇒ `OFF`）。

**默认值刻意与 G.729 相反**：这张卡是可选的，而且 OFF 必须是"不会影响其它任何东西"
的那一侧——OFF 时 `ilibc` 目标不存在、一个源文件都不编、`third_party/libilbc` 不在
任何包含路径上、`iLBC` 这个名字在工厂里完全不存在。ON 时才有 iLBC。

### 4.3 host 单测（MSVC / clang++ / g++）

`native_build/verification/rtp/host_tests/CMakeLists.txt` 有同样的
`LAYANALYZER_ENABLE_ILBC` 选项（默认 OFF）：打开时把 84 个源文件追加进
`RTP_HOST_SOURCES`，并把 `third_party/libilbc` 与 `LAYANALYZER_ENABLE_ILBC=1` 加进
目标；告警抑制用 `set_source_files_properties(... COMPILE_OPTIONS)`
（`-w` / MSVC 的 `/W0`）**只作用于这些第三方文件**，不放宽整个 target。

`layanalyzer/rtp/codecs/ILBC.cpp` 与 `lib/ILBCTest.cpp` 在 host 工程里是**无条件**
编译的（不在 `if()` 里），OFF 构建会编译到它们并把它们变成空翻译单元——这正是
"OFF 配置也编得过"的证据。

### 4.4 上游文件修改

**无。** 162 个上游文件全部原样（已用 `cmp` 逐个与下载的 tarball / `LICENSE` 比对，162/162 一致），未打补丁、未改
一行。所有编译期问题都通过 §5 的 shim 头文件和 CMake 宏解决，这样以后换 commit
重新拉取时可以直接 `diff` 核对。

---

## 5. Shim 头文件

上游这三棵树会 `#include` 一批 `rtc_base/` 与 `absl/` 的头文件，而那些头文件本身又
拖着 WebRTC 的 `api/` 树、absl 和 logging。这里不引入它们，而是为**实际被包含到的
那 6 个路径**各写一个最小头文件。每个 shim 都在文件头注明：它替代哪个上游头文件、
必须提供哪些宏/符号。

| shim | 替代 | 提供 | 谁需要 |
|---|---|---|---|
| `rtc_base/system/arch.h` | 上游同名 | **什么都不提供**（见 §4.1） | `decode.c` |
| `rtc_base/sanitizer.h` | 上游同名 | `RTC_NO_SANITIZE(what)`，以及 `rtc_AsanPoison` / `rtc_AsanUnpoison` / `rtc_MsanMarkUninitialized` / `rtc_MsanCheckInitialized` 四个空实现 | `cb_construct.c`、`create_augmented_vec.c`、`smooth_out_data.c`、`division_operations.c`、`downsample_fast.c`、`filter_ma_fast_q12.c`、`levinson_durbin.c` |
| `rtc_base/compile_assert_c.h` | 上游同名 | `RTC_COMPILE_ASSERT(expr)`（用 `__LINE__` 拼 typedef 名，因为 `spl_inl.h` 在同一翻译单元里用了两次） | `common_audio/signal_processing/include/spl_inl.h` |
| `rtc_base/checks.h` | 上游同名 | `RTC_CHECK[_EQ/_NE/_LT/_LE/_GT/_GE]`、`RTC_DCHECK[_…]` | `ilbc.c`、`auto_correlation.c`、`downsample_fast.c`、`filter_ar_fast_q12.c`、`min_max_operations.c` |
| `rtc_base/numerics/safe_conversions.h` | 上游同名 | `rtc::saturated_cast<T>(value)`（钳到目标类型范围） | `dot_product_with_scale.cc` |
| `absl/base/attributes.h` | 上游 Abseil 同名 | `ABSL_MUST_USE_RESULT`（另附 `ABSL_ATTRIBUTE_UNUSED` / `ABSL_ATTRIBUTE_ALWAYS_INLINE`） | `cb_construct.h`、`decode.h`、`decode_residual.h`、`get_cd_vec.h` |

关于 `rtc_base/checks.h` 的语义：`RTC_CHECK` **始终生效**，`RTC_DCHECK` 在 `NDEBUG`
下**编译掉**、否则生效并 `abort()`——与上游一致（上游的 DCHECK 就是"release 编译掉、
debug 生效"）。本项目的 Debug 构建不定义 `NDEBUG`，所以 host 单测跑的是"检查生效"
的那一侧。

关于 `absl/base/attributes.h`：执行卡列的 shim 清单只提到 `rtc_base/`，但这个头文件
是被 `cb_construct.h` / `decode.h` / `decode_residual.h` / `get_cd_vec.h`
**无条件包含**的，缺了它整个 ilbc 目录编不过。它只用到一个宏
（`ABSL_MUST_USE_RESULT`），所以只写这一个小头文件，而不是把 Abseil 拉进来。

---

## 6. 许可证

**libilbc 是 3-clause BSD。** `COPYING` 是上游仓库根 `LICENSE` 的逐字节原文
（Copyright (c) 2011, The WebRTC project authors，3 条款 BSD，1,511 字节）。

`common_audio/third_party/spl_sqrt_floor/LICENSE` 是那一棵子目录自己的许可证说明
（Wilco Dijkstra 1996 的平方根例程，作者在邮件里明确声明为 public domain）；它随
该目录的源码一起入库，因为 `spl_sqrt_floor.c` 是要编译的。

**这对本仓库的影响与 bcg729 完全不同**：BSD-3 与 GPL 双向兼容，所以打开
`LAYANALYZER_ENABLE_ILBC` **不改变**构建的分发许可证——ON 与 OFF 都是
`GPL-2.0-or-later`（如果同时开着 `LAYANALYZER_ENABLE_G729`，则仍是 GPL-3.0）。
`LICENSE` / `THIRD_PARTY_NOTICES.md` /
`app/src/main/assets/THIRD_PARTY_NOTICES.txt` 里 libilbc 的条目按此措辞。

本目录**只**包含库本体与它依赖的三个上游目录的源码，没有带上游 `test/`。
