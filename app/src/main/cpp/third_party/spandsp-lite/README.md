# spandsp-lite

LayerAnalyzer 内嵌的 **spandsp 子集**：只有 G.722、G.726 和它们需要的 bitstream
码流读写。给 RTP4-NAT-01（G.722）和 RTP4-NAT-02（G.726）的音频解码器用。

本目录**不是**完整的 spandsp，也没有 autotools 构建；它由执行卡 RTP4-BLD-01 引入，
只保留五个 `.c` 文件及其传递包含闭包。

---

## 1. 来源

| 项 | 值 |
|---|---|
| 上游 | `https://github.com/freeswitch/spandsp` |
| 固定 commit | `8f1e1646bdec99eac5fd2cd92c35563f736b9b89` |
| tarball | `https://codeload.github.com/freeswitch/spandsp/tar.gz/8f1e1646bdec99eac5fd2cd92c35563f736b9b89` |
| tarball 大小 | 5,090,034 字节 |
| tarball SHA-256 | `1cb9a0ee3a68a20e84db9702cb82ac643b27e15820e74eb5a69511952dfa27b2` |
| 许可证 | LGPL-2.1（`COPYING`，见 §5） |

复现方式：

```bash
curl -sSL -o spandsp.tar.gz \
  "https://codeload.github.com/freeswitch/spandsp/tar.gz/8f1e1646bdec99eac5fd2cd92c35563f736b9b89"
sha256sum spandsp.tar.gz
# 1cb9a0ee3a68a20e84db9702cb82ac643b27e15820e74eb5a69511952dfa27b2
tar xzf spandsp.tar.gz          # 解出 spandsp-8f1e1646bdec99eac5fd2cd92c35563f736b9b89/
```

`src/`、`include/` 下除 `include/config.h` 外的每一个文件都是从该 tarball
**逐字节原样复制**的（已用 `sha256sum` 逐一比对，见 §3）。整棵上游源码树**没有**
入库，autotools 文件（`configure.ac`、`Makefile.am`、`m4/`、`config/`、`win/` …）
一律不带。

---

## 2. 目录内容

```
src/g722.c                      <- 上游 src/g722.c
src/g726.c                      <- 上游 src/g726.c
src/bitstream.c                 <- 上游 src/bitstream.c
src/alloc.c                     <- 上游 src/alloc.c            （span_alloc / span_free，见 §3.1）
src/vector_int.c                <- 上游 src/vector_int.c      （vec_circular_dot_prodi16，见 §3.1）

include/floating_fudge.h        <- 上游 src/floating_fudge.h   （注意：在 src/ 下，不在 src/spandsp/ 下）
include/mmx_sse_decs.h          <- 上游 src/mmx_sse_decs.h    （vector_int.c 包含它）
include/spandsp/alloc.h
include/spandsp/bit_operations.h
include/spandsp/bitstream.h
include/spandsp/fast_convert.h
include/spandsp/g711.h
include/spandsp/g722.h
include/spandsp/g726.h
include/spandsp/saturated.h
include/spandsp/stdbool.h
include/spandsp/telephony.h
include/spandsp/vector_int.h
include/spandsp/private/bitstream.h
include/spandsp/private/g722.h
include/spandsp/private/g726.h

include/config.h                <- 本项目手写，非上游文件（见 §4）
COPYING                         <- 上游 COPYING 原文
README.md                       <- 本文件
```

`spandsp/` 与 `spandsp/private/` 两级目录结构必须保留：`.c` 是按
`#include "spandsp/private/g722.h"` 这种形式引用的。

这 16 个头文件是五个 `.c` 的**验证过的传递包含闭包**（逐个展开每个源文件和头文件的
`#include`）。闭包内唯一的非本地包含是 `config.h`；其余全部是标准 C 头文件
（`<inttypes.h>`、`<memory.h>`、`<stdlib.h>`、`<string.h>`、`<assert.h>`、
`<math.h>`、`<stdbool.h>`、`<limits.h>`、`<stdio.h>`、`<stdarg.h>`、`<fcntl.h>`、
`<errno.h>`、`<signal.h>`、`<sys/time.h>`、`<time.h>`）。

---

## 3. 裁剪清单

**保留**

- `g722.c`：G.722 编解码器（NAT-01 只用 `g722_decode_*`，但编码器在同一个 `.c` 里，
  不拆）。
- `g726.c`：G.726 编解码器，含 `g726_encode`（NAT-02 的 host 单测要用编码器造码流）。
- `bitstream.c`：G.726 的位打包（`G726_PACKING_LEFT/RIGHT`）依赖它。
- `alloc.c`、`vector_int.c`：**链接期的硬依赖**，见 §3.1。
- 上述五个 `.c` 的传递包含闭包，共 16 个头文件。
- `COPYING`：上游原文。

### 3.1 为什么要多带 `alloc.c` 和 `vector_int.c`

执行卡的文件清单只有 `g722.c` / `g726.c` / `bitstream.c`。只编这三个文件可以编译通过，
但**链接不过**——它们引用了定义在别处的三个符号。实测（NDK r27 clang，aarch64）：

```
$ llvm-nm -u g722.o g726.o bitstream.o | sort -u
                 U span_alloc                  <- src/alloc.c
                 U span_free                   <- src/alloc.c
                 U vec_circular_dot_prodi16    <- src/vector_int.c
```

```
/usr/bin/ld: .../g722.c.o: in function `g722_decode_init':
g722.c:417: undefined reference to `span_alloc'
/usr/bin/ld: .../g722.c.o: in function `g722_decode_free':
g722.c:452: undefined reference to `span_free'
/usr/bin/ld: .../g722.c.o: in function `g722_decode':
g722.c:401: undefined reference to `vec_circular_dot_prodi16'
collect2: error: ld returned 1 exit status
```

所以两个文件必须一起带上（顺带 `vector_int.c` 包含的 `mmx_sse_decs.h`）。它们都是
上游原样文件，没有改动：

- `alloc.c`（175 行）——`span_alloc`/`span_free`/`span_realloc` 只是 malloc/free 的
  间接层，允许调用方用 `span_mem_allocators()` 换分配器。`vector_int.c` 的 SIMD 分支
  由 `SPANDSP_USE_MMX` 等宏控制，本子集不定义它们，走可移植的 C 实现，因此
  `mmx_sse_decs.h` 在这个配置下不包含任何 intrinsics 头。
- 已确认预编译的 `libwireshark.so` 没有导出任何 `g722*`/`g726*`/`span_*`/`vec_*`
  符号，不会与它冲突。

**删除（上游有、这里不带）**

| 类别 | 例子 | 原因 |
|---|---|---|
| 全部其它编解码器与 DSP | `src/g711.c`、`src/gsm0610_*.c`、`src/v18.c`、`src/t30.c`、`src/t38*.c`、`src/v8.c`、`src/tone_detect.c` … | 本系列只需要 G.722 / G.726 |
| 全部测试与测试数据 | `tests/`、`test-data/`、`spandsp-sim/`、`unpack_*_data.sh` | 不进 App；且部分是 GPL-2（见 §5） |
| 构建系统 | `configure.ac`、`configure.gnu`、`Makefile.am`、`m4/`、`config/`、`win/`、`bootstrap.sh`、`autogen.sh`、`spandsp.pc.in`、`spandsp.spec` | 执行卡禁止引入 autotools；由 CMake 直接编译 |
| 文档与打包 | `doc/`、`NEWS`、`ChangeLog`、`AUTHORS`、`README`、`README.testdata`、`debian/`、`tools/`、`DueDiligence`、`wrapper.xsl`、`yum-prepare.sh`、`debian-prepare.sh` | 与构建无关 |
| 除了闭包以外的头文件 | `src/spandsp/*.h`、`src/*.h` 中未列出的那些 | 用不到；带上会平白扩大体积与许可证面 |

**上游文件修改**：**无**。五个 `.c` 和 16 个头文件全部原样，未打补丁、未改一行。
编译期的问题全部通过 CMake 的宏定义解决（见 §4），这样以后换 commit 重新拉取时
可以用 `diff` 直接核对。

---

## 4. 构建方式

### 4.1 `HAVE_CONFIG_H` / `config.h`

三个源文件都有：

```c
#if defined(HAVE_CONFIG_H)
#include "config.h"
#endif
```

`defined()` 只判断宏**是否存在**，与它的值无关，所以执行卡里的 `HAVE_CONFIG_H=0`
并不能关掉这个 `#include`——写 `0` 和写 `1` 完全一样，都要求有一个 `config.h`。

本子集采取的方案是：**定义 `HAVE_CONFIG_H=1`，并在 `include/` 下手写一个最小
`config.h`**（不进上游的 `config.h.in`，那是 autoconf 的模板，含几百个无关探测）。
另一个方案是干脆不定义 `HAVE_CONFIG_H`，但那样 `HAVE_STDBOOL_H` / `HAVE_MATH_H`
也都不存在，`spandsp/stdbool.h` 的 `typedef int _Bool;` 和 `floating_fudge.h` 里
那些 `static __inline__` 的 `sin/cos/...` 兜底定义会真的被编译，在 NDK r27 的
clang（C99 起隐式函数声明是错误）上直接编译失败。实测输出：

```
include/spandsp/stdbool.h:43:17: error: cannot combine with previous 'int' declaration specifier
include/floating_fudge.h:40:20: error: call to undeclared library function 'sin' ...
```

所以采用定义 `HAVE_CONFIG_H=1` + 最小 `config.h` 的方案。

`include/config.h` 里定义的宏（**全部**）：

| 宏 | 值 | 依据 |
|---|---|---|
| `HAVE_STDBOOL_H` | 1 | bionic 与 MSVC 2013+ 都有 `<stdbool.h>` |
| `HAVE_MATH_H` | 1 | 两边的 CRT 都有 `<math.h>` |
| `HAVE_SINF` | 1 | 同上；定义后 `floating_fudge.h` 不再重定义它们 |
| `HAVE_COSF` | 1 | 同上 |
| `HAVE_TANF` | 1 | 同上 |
| `HAVE_ASINF` | 1 | 同上 |
| `HAVE_ACOSF` | 1 | 同上 |
| `HAVE_ATANF` | 1 | 同上 |
| `HAVE_ATAN2F` | 1 | 同上 |
| `HAVE_CEILF` | 1 | 同上 |
| `HAVE_FLOORF` | 1 | 同上 |
| `HAVE_POWF` | 1 | 同上 |
| `HAVE_EXPF` | 1 | 同上 |
| `HAVE_LOGF` | 1 | 同上 |
| `HAVE_LOG10F` | 1 | 同上 |

**刻意不定义**

- `HAVE_TGMATH_H`：bionic 没有 `<tgmath.h>`（NDK 27 的
  `sysroot/usr/include/tgmath.h` 不存在）。定义了会在 `g722.c` / `g726.c` 里
  编译失败。
- `SPANDSP_USE_FIXED_POINT`：用定点实现会改变解码输出，本系列要的是浮点实现。
- `SPANDSP_USE_EXPORT_CAPABILITY`：只在 GCC + 符号可见性下有意义，Android 静态
  链接进主库不需要。
- `HAVE_LRINT` / `HAVE_LRINTF`：`fast_convert.h` 只在注释里提到它们，源码里没有
  用到，定义与否都不影响编译产物。

### 4.2 Android（NDK r27 / clang，arm64-v8a 与 x86_64）

由 `app/src/main/cpp/CMakeLists.txt` 里的 `spandsp_lite` 静态库编译：

```cmake
add_library(spandsp_lite STATIC
    third_party/spandsp-lite/src/g722.c
    third_party/spandsp-lite/src/g726.c
    third_party/spandsp-lite/src/bitstream.c
    third_party/spandsp-lite/src/alloc.c
    third_party/spandsp-lite/src/vector_int.c)
target_include_directories(spandsp_lite PUBLIC third_party/spandsp-lite/include)
target_compile_definitions(spandsp_lite PRIVATE HAVE_CONFIG_H=1)
set_target_properties(spandsp_lite PROPERTIES
    POSITION_INDEPENDENT_CODE ON C_STANDARD 99 C_STANDARD_REQUIRED ON)
```

它是 `STATIC` + `POSITION_INDEPENDENT_CODE`，链接进 `liblayanalyzer.so`
（在 `target_link_libraries` 里排在 `wireshark` 之前），不新增 `.so`，不影响
16 KB 页对齐。这些文件是 C 源码，随 CMake 的 C 编译器编译（不是 C++）。

`spandsp/bit_operations.h` 在 `#if defined(__i386__) || defined(__x86_64__)` 里
定义 `SPANDSP_USE_86_ASM`（内联 x86 汇编实现 `top_bit`/`bottom_bit`）。arm64 上
`__x86_64__` 不存在，走的是可移植分支，**这个头文件不需要修改**；x86_64 构建
（`assembleEmulator`、以及 x86_64 的 host 构建）上它启用的是真实的 x86 汇编。

### 4.3 host 单测（MSVC / clang++ / g++ / WSL）

`native_build/verification/rtp/host_tests/CMakeLists.txt` 把同样五个 `.c` 文件加进
`RTP_HOST_SOURCES`，并把 `third_party/spandsp-lite/include` 加进包含路径（RTP4-NAT-01 /
NAT-02 的 host 用例要链接这两套解码器）。该工程原本只启用 CXX，为此外层
`project(... LANGUAGES C CXX)` 增加了 C。

Windows 上 host 构建优先用 MSVC `cl`，需要额外的编译期开关，全部通过
`set_source_files_properties(... COMPILE_DEFINITIONS/COMPILE_OPTIONS)` **只作用于这些
第三方文件**，不在 target 级别放宽：

| 开关 | 用途 |
|---|---|
| `__inline__=__inline` | 上游用 GCC 的拼写 `static __inline__`；MSVC 只认识 `__inline`，否则报 C2054/C2143（`saturated.h`、`bit_operations.h`、`g711.h`） |
| `LIBSPANDSP_EXPORTS` | 不定义时 `telephony.h` 在 Windows 上把 `SPAN_DECLARE` 展开成 `__declspec(dllimport)`，定义这些函数会报 C2491 |
| `/W0`（MSVC）/ `-w`（其它） | 第三方源码的告警不处理；**错误**仍然会让构建失败 |
| `-I<构建目录>/spandsp-msvc-shim` | 仅 MSVC：`alloc.c` 无条件 `#include <sys/time.h>`，MSVC 没有这个头（也用不到它的任何内容）。构建时生成一个只包含 `<time.h>` 的兼容头放进构建目录，并且只加给这些第三方源文件——放进 `include/` 会遮蔽真正的系统头，Android 构建不需要它。 |

`HAVE_CONFIG_H=1` 在两种构建里取值一致；Android 构建不需要上面任何一条 MSVC 开关。

### 4.4 消费方注意（NAT-01 / NAT-02）

spandsp 的公开头文件**不自包含**：`SPAN_DECLARE` 定义在 `spandsp/telephony.h`，
`int16_t` 之类的类型来自 `<inttypes.h>`/`<stdint.h>`。所以引用顺序必须是

```c
#include <inttypes.h>
#include "spandsp/telephony.h"
#include "spandsp/alloc.h"
#include "spandsp/g722.h"   /* 或 g726.h */
```

漏掉 `spandsp/telephony.h` 会在 MSVC 上报 C2061/C2059（`SPAN_DECLARE` 未定义），
漏掉 `<stdint.h>` 会报类型未定义。上游自己的 `.c` 就是这么写的。

---

## 5. 许可证

`COPYING` 是上游 `COPYING` 的**原文**（853 行，45,595 字节）。开头三行写明：
spandsp 库本体是 **LGPL 2.1**，**测试套件和部分支撑代码是 GPL 2**，两个许可证的全文
都在文件里（LGPL-2.1 从第 7 行开始，GPL-2 从第 514 行开始）。

本子集**只**包含库本体的源码，没有带 `tests/`、`test-data/`、`spandsp-sim/`
等 GPL-2 部分，因此本目录下所有文件都按 **LGPL-2.1** 使用。

`LICENSE` / `THIRD_PARTY_NOTICES.md` 里 spandsp 的条目由 RTP4-ARCH-01 维护。
