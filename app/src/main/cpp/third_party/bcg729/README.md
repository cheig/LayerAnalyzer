# bcg729

LayerAnalyzer 内嵌的 **bcg729**（G.729 / G.729A / G.729B 编解码器），由执行卡
RTP4-BLD-02 引入，给 RTP4-NAT-03 的 G.729 音频解码器用。

本目录**不是**完整的 bcg729 上游源码树，也没有 autotools/CMake 构建；它只保留
`src/` 下的 26 个 `.c`、30 个 `.h` 和 `include/bcg729/` 下的两个公开头文件。
整个上游源码树**未修改一行**。

---

## 1. 来源

| 项 | 值 |
|---|---|
| 上游 | `https://github.com/BelledonneCommunications/bcg729` |
| 固定 tag | `1.1.1` |
| tarball | `https://codeload.github.com/BelledonneCommunications/bcg729/tar.gz/refs/tags/1.1.1` |
| tarball 大小 | 122,475 字节 |
| tarball SHA-256 | `68599a850535d1b182932b3f86558ac8a76d4b899a548183b062956c5fdc916d` |
| 许可证 | **GPL-3.0**（`COPYING`，见 §5） |

复现方式：

```bash
curl -sSL -o bcg729-1.1.1.tar.gz \
  "https://codeload.github.com/BelledonneCommunications/bcg729/tar.gz/refs/tags/1.1.1"
sha256sum bcg729-1.1.1.tar.gz
# 68599a850535d1b182932b3f86558ac8a76d4b899a548183b062956c5fdc916d
tar xzf bcg729-1.1.1.tar.gz        # 解出 bcg729-1.1.1/
```

`src/`、`include/` 下的每一个文件都是从该 tarball **逐字节原样复制**的
（已用 `cmp` 与 `sha256sum` 逐一比对，见 §3）。

---

## 2. 目录内容

```
src/*.c                          <- 上游 src/*.c        （全部 26 个，见 §3）
src/*.h                          <- 上游 src/*.h        （全部 30 个，见 §3）

include/bcg729/decoder.h         <- 上游 include/bcg729/decoder.h
include/bcg729/encoder.h         <- 上游 include/bcg729/encoder.h

COPYING                          <- 上游 LICENSE.txt 原文（见 §5）
README.md                        <- 本文件
```

26 个 `.c`（`encoder.c`、`decoder.c`、`vad.c`、`cng.c`、`dtx.c` 以及全部 DSP 与
量化模块）都要编：本系列只用解码器，但上游把编解码放在同一批文件里，而且
`decoder.c` 会引用 `vad`/`cng`/`dtx` 的符号，拆不开。文件清单**显式列出**在
两份 `CMakeLists.txt` 里，不用 GLOB。

30 个内部头文件**平铺在 `src/` 下**（没有 `src/bcg729/` 这层），源文件按**裸文件名**
引用它们，例如：

```c
#include "typedef.h"
#include "codecParameters.h"
#include "basicOperationsMacros.h"
```

所以 `src/` 必须进入**库自身**编译单元的包含路径。`include/` 是给消费方
（`G729.cpp`、host 用例）以及 `src/typedef.h` 自己用的：

```c
src/typedef.h:29:#include "bcg729/encoder.h"
src/typedef.h:30:#include "bcg729/decoder.h"
```

**完整的包含闭包**（逐个展开每个 `.c` 和 `.h` 的 `#include`）：

| 类别 | 内容 |
|---|---|
| `src/` 内部头文件 | 全部 30 个，按裸文件名引用 |
| 公开头文件 | `bcg729/encoder.h`、`bcg729/decoder.h` |
| 需要跳过的 | `config.h`（只有 `src/typedef.h` 引用它，见 §4.1） |
| 系统头文件 | `<stdint.h>`、`<stdlib.h>`、`<string.h>` —— 只有这三个 |

闭包内**没有**任何平台分支头、没有 math 库、没有 `sys/` 头，所以 Android 和
host 两边都不需要额外的兼容 shim。

---

## 3. 裁剪清单

**保留**

- `src/*.c`：全部 **26** 个。
- `src/*.h`：全部 **30** 个。
- `include/bcg729/decoder.h`、`include/bcg729/encoder.h`：仅有的两个公开头文件。
- `COPYING`：上游 GPL-3.0 原文。

**删除（上游有、这里不带）**

| 类别 | 例子 | 原因 |
|---|---|---|
| 上游测试套件 | `test/`（`testCampaign.c`、`testUtils.c`、…） | 执行卡明确要求跳过；它是独立的测试工程，不参与 App 链接 |
| 构建系统 | `CMakeLists.txt`、`Makefile.am`、`configure.ac`、`autogen.sh`、`Android.mk`、`Bcg729Config.cmake.in`、`libbcg729.pc.in`、`config.h.cmake`、`include/CMakeLists.txt`、`include/Makefile.am`、`include/bcg729/Makefile.am`、`src/CMakeLists.txt`、`src/Makefile.am`、`build/` | 由 CMake 直接编译这两个目录下的源码；执行卡不引入上游构建 |
| MSVC 的 `stdint.h` 垫片 | `include/MSVC/stdint.h` | 见 §3.1 |
| 文档与打包 | `README.md`（上游的）、`CHANGELOG.md`、`AUTHORS.md`、`LICENSE.txt`、`.gitignore` | 与构建无关；许可证正文另存为 `COPYING` |

### 3.1 为什么不要 `include/MSVC/stdint.h`

上游带了一个 MSVC 用的 `<stdint.h>` 垫片，给 VS2010 以前的编译器用（那时 CRT 里
还没有 `<stdint.h>`）。本项目的三种构建都用现代编译器——NDK r27 的 clang、以及
host 侧的 MSVC 2015+ / clang++ / g++——它们的 CRT 都有 `<stdint.h>`，所以不复制
这个垫片。带上它反而会在 MSVC 的包含路径上遮蔽真正的系统头。

### 3.2 上游文件修改

**无。** 26 个 `.c`、30 个 `.h`、2 个公开头文件和 GPL-3.0 正文全部原样，未打补丁、
未改一行。用 `cmp` 逐一与 tarball 比对，全部一致（56 个 `src/` 文件 + 2 个公开
头文件 + `COPYING`）。编译期的问题全部通过 CMake 宏解决（见 §4），这样以后换 tag
重新拉取时可以直接 `diff` 核对。

> `COPYING` 的内容是上游 `LICENSE.txt` 的**逐字节原文**（GPL-3.0，621 行，
> 32,473 字节，SHA-256 `1b3782ccad7b8614100cda30d3faf42fc39f2e97932908c543005053b654ca68`）；
> 执行卡要求文件名是 `COPYING`，这里按卡改名，内容一字未动。

---

## 4. 构建方式

### 4.1 **不需要 `config.h`**（与 BLD-01 不同）

`src/typedef.h:24` 只有一处配置探测：

```c
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
```

注意这里是**裸 `#ifdef`**，不是 spandsp 那种 `#if defined(HAVE_CONFIG_H)`——但两者的
效果一样：只看宏**是否存在**，与值无关。区别在于**这里的正确做法是干脆不定义
`HAVE_CONFIG_H`**，那个 `#include` 就被跳过了，因此本目录**没有、也不需要**
`config.h`。

上游的 `config.h.cmake` 只提供包元数据：

```
PACKAGE / PACKAGE_NAME / PACKAGE_VERSION / PACKAGE_STRING /
PACKAGE_TARNAME / PACKAGE_BUGREPORT / PACKAGE_URL / VERSION / BCG729_STATIC
```

已在 `src/` 下 grep 确认：**没有任何源码读这些元数据宏**（`PACKAGE`、`VERSION`、
`BCG729_STATIC` 在 `src/` 里零命中）。所以：

- **不**引入上游的 `config.h.cmake`；
- **不**手写 `config.h`；
- 两份构建（Android 与 host）都**不定义** `HAVE_CONFIG_H`。

**这是刻意与 RTP4-BLD-01 不对称的，不是遗漏。** spandsp 那边必须定义
`HAVE_CONFIG_H=1` 并手写一个最小 `config.h`，因为它的 `stdbool.h`/`floating_fudge.h`
会在宏缺失时展开出 GCC 拼写的兜底定义，在 clang 上直接编译失败；bcg729 的
`config.h` 里没有任何这种"关掉某个宏就会炸"的开关，唯一的后果就是少包一个空头文件。

### 4.2 **`BCG729_STATIC`：静态链接的关键，且必须传给消费方**

`include/bcg729/decoder.h:27-40`（`encoder.h` 里同样一段）：

```c
#ifdef _WIN32
  #ifdef BCG729_STATIC
    #define BCG729_VISIBILITY
  #else
    #ifdef BCG729_EXPORTS
      #define BCG729_VISIBILITY __declspec(dllexport)
    #else
      #define BCG729_VISIBILITY __declspec(dllimport)   /* <- 默认分支 */
    #endif
  #endif
#else
  #define BCG729_VISIBILITY __attribute__ ((visibility ("default")))
#endif
```

本项目把 bcg729 **静态**链进 `liblayanalyzer.so`（不是独立的 DLL），所以 Windows 上
不定义任何宏会走 `dllimport` 分支，函数被声明成 `__imp_…`，**MSVC 的 host 构建会在
链接期报未解析的外部符号**。上游为这种情况提供了现成的开关：**`BCG729_STATIC`**，
它把宏展开成空。

因此两份构建都对 bcg729 定义 `BCG729_STATIC`。Android 构建里它是
`PUBLIC`（`target_compile_definitions(bcg729 PUBLIC BCG729_STATIC)`），这样
`G729.cpp`（RTP4-NAT-03）和 host 用例也能继承到——**消费方同样会包含这两个公开头
文件，所以这个宏不能只加在库自己身上**（`PRIVATE`）。在 Android/clang 上
`_WIN32` 不成立，走的是 `__attribute__((visibility("default")))` 分支，这个定义是
空操作。

> 同样与 BLD-01 不同：spandsp 没有"静态库"开关，那边只能反向利用它的
> `LIBSPANDSP_EXPORTS`（定义它来避免 `dllimport`）。bcg729 提供了语义正确的
> `BCG729_STATIC`，所以这里不需要那种重载。

### 4.3 其它配置项：没有

- `BCG729_INLINE`（12 处使用）在 `src/utils.h:22-26` 自己处理了 MSVC
  （`_MSC_VER` → `__inline`，否则 `inline`），不需要外部定义。
- `src/` 里**没有** `HAVE_*`、`WORDS_BIGENDIAN`、定点/浮点开关或其它条件编译门
  （`HAVE_CONFIG_H` 是唯一一处）。只有 `#ifdef _WIN32` / `#ifdef _MSC_VER` 这类
  编译器自带的宏。
- 因此两份构建对该库的编译期定义**只有** `BCG729_STATIC` 一条。

### 4.4 Android（NDK r27 / clang，arm64-v8a 与 x86_64）

由 `app/src/main/cpp/CMakeLists.txt` 编译成静态库 `bcg729`，整体放在 CMake 选项
`LAYANALYZER_ENABLE_G729` 后面（**默认 ON**）：

```cmake
option(LAYANALYZER_ENABLE_G729 "Build the G.729 decoder (GPL-3.0)" ON)
if(LAYANALYZER_ENABLE_G729)
    add_library(bcg729 STATIC <26 个 src/*.c>)
    target_include_directories(bcg729
        PUBLIC  third_party/bcg729/include
        PRIVATE third_party/bcg729/src)
    target_compile_definitions(bcg729 PUBLIC BCG729_STATIC)
    set_target_properties(bcg729 PROPERTIES POSITION_INDEPENDENT_CODE ON ...)
    target_link_libraries(${CMAKE_PROJECT_NAME} PRIVATE bcg729)
    target_compile_definitions(${CMAKE_PROJECT_NAME} PRIVATE LAYANALYZER_ENABLE_G729=1)
endif()
```

它是 `STATIC` + `POSITION_INDEPENDENT_CODE`，链接进 `liblayanalyzer.so`，**不新增
`.so`**，因此 ABI 数量和 16 KB 页对齐都不受影响。这些是 C 源码，随 CMake 的 C
编译器编译。

`LAYANALYZER_ENABLE_G729=1` 加在**主库**的编译单元上，RTP4-NAT-03 的 `G729.cpp`
用它做 `#ifdef`；开关关闭时这个宏**不存在**，源码里必须按"未定义"处理。

Gradle 侧由 `app/build.gradle.kts` 的 `externalNativeBuild.cmake.arguments` 传入
`-DLAYANALYZER_ENABLE_G729=ON|OFF`，由 Gradle 属性 `layanalyzerEnableG729` 控制
（`-PlayanalyzerEnableG729=false` 关闭；默认 `true` ⇒ `ON`）。

### 4.5 host 单测（MSVC / clang++ / g++ / WSL）

`native_build/verification/rtp/host_tests/CMakeLists.txt` 有同样的
`LAYANALYZER_ENABLE_G729` 选项（默认 ON）：打开时把 26 个 `.c` 追加进
`RTP_HOST_SOURCES`，并把 `third_party/bcg729/include` 与 `third_party/bcg729/src`
加进包含路径。与 Android 侧的差别只有两点，都是 host 工程本来的约定：

- 宏与告警抑制用 `set_source_files_properties(... COMPILE_DEFINITIONS/COMPILE_OPTIONS)`
  **只作用于这些第三方文件**（`-w` / MSVC 的 `/W0`），不放宽整个 target；
- 第三方文件也走 host 工程自己的包含路径，所以 `include/` 和 `src/` 都显式列出。

`BCG729_STATIC` 在 host 构建里是**必需**的（§4.2）：host 侧在 Windows 上优先用
MSVC，而 Android 侧不需要它。

---

## 5. 许可证

**bcg729 是 GPL-3.0。** `COPYING` 是上游 `LICENSE.txt` 的原文（GNU 通用公共许可证
**第 3 版**，2007-06-29，621 行，32,473 字节）。

这对本仓库的影响（由 RTP4-ARCH-01 决策，记录在
`docs/rtp_voip_media_tasks/task_rtp_m4_codecs.md` 附录 A）：

- App 的基础分发许可证是 `GPL-2.0-or-later`；`bcg729` 是 GPL-3.0，与
  `GPL-2.0-only` 不兼容，但 `GPL-2.0-or-later` 的 "or later" 允许升版，所以
  **链接了 bcg729 的构建整体按 GPL-3.0 分发**（也就是默认构建）；
- `-PlayanalyzerEnableG729=false` 的构建不链接 bcg729，仍是 `GPL-2.0-or-later`。

`LICENSE` / `THIRD_PARTY_NOTICES.md` / `app/src/main/assets/THIRD_PARTY_NOTICES.txt`
里 bcg729 的条目由 RTP4-ARCH-01 建立、由 RTP4-BLD-02 更新为"已入库"。

本目录**只**包含库本体的源码，没有带上游 `test/`，因此目录下所有源码文件都按
**GPL-3.0** 使用。
