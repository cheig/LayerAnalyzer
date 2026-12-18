# LayerAnalyzer

[English](README.en.md)

LayerAnalyzer 是一个基于 Wireshark 5.0.0 的 Android 网络抓包与分析工具，使用 Kotlin、Jetpack Compose 和 C++ JNI 实现。

原作者与维护者：[cheig](https://github.com/cheig)。原项目仓库：[cheig/LayerAnalyzer](https://github.com/cheig/LayerAnalyzer)。原创代码 Copyright (c) 2026 cheig；作者与贡献说明见 [AUTHORS.md](AUTHORS.md)，版权说明见 [COPYRIGHT](COPYRIGHT)。

内置引擎已升级至上游受支持的 Wireshark 5.0.0（含静态链接 `libxml2 2.14.6`），历史 4.0.10 安全评估追溯与维护说明见 [安全维护评估](docs/wireshark-security-maintenance.md)。

## 功能

- 打开 PCAP/PCAPNG，分页浏览数据包、协议树、字节数据和 Wireshark 显示过滤结果；支持显示过滤器自动补全 / 增量构造（Prepare as Filter）、可编辑着色规则、时间参考与时间位移、自定义列、分析配置档（Profiles）以及协议开关与受保护 UAT 解密表。
- 查看协议统计、通信关系、TCP/UDP 流、通用多协议时序图、TCP 流质量图与 SRT、SCTP 关联分析，提取 HTTP 对象；在“HTTP 对象 → HTTP / WebSocket”视图中查看 HTTP/1.1、HTTP/2 子流与 WebSocket 请求-响应（支持 gzip/deflate/br 解压及 JSON/XML/图片预览），并受敏感导出确认保护地导出 HAR 或复制 cURL。
- 支持多文件合并（PCAP/PCAPNG）与多配方 A/B 对比，并覆盖 23 个协议族、265 个映射目标的按需离线协议规范阅读与跨版本对比。
- 通过 Android VPN 接口采集设备流量；启用时需要用户授予 VPN 权限。
- [TLS 解密](docs/vpn_tls_decryption_usage.md)：为抓包导入匹配的 NSS 密钥日志，或手动开启本地 VPN 代理，分析获授权应用的 TLS 1.2/1.3 over TCP 流量；支持本地 CA 证书的加密 PKCS#12（`.p12`）备份与恢复。
- 分析 SIP、RTP 和 RTCP，查看流统计与通话关系，播放或导出支持的音频与视频。
- 蜂窝信令分析与采集：离线导入并分析 LTE/NR RRC、NAS、IMS/SIP 会话与多格式导出，查看蜂窝 RRC 测量曲线；支持在已 root 的 ARM64 设备上由用户手动发起实时蜂窝信令采集，并在统一历史中筛选、排序与管理会话。
- 可选的 AI 辅助分析：配置自己的服务和 API 密钥，通过隐私模式控制发送给模型的数据；结论包含可核查的数据包证据。

Android 8.0（API 26）及以上。正式安装包面向 ARM64；开发构建同时支持 x86_64 模拟器。

## 应用截图

点击截图可查看原图。

| 数据包列表 | 协议解析 | 字节视图 |
|:---:|:---:|:---:|
| <a href="assets/images/Screenshot_2026-10-05-12-50-42-652_com.layeranalyzer.android-edit.jpg"><img src="assets/images/Screenshot_2026-10-05-12-50-42-652_com.layeranalyzer.android-edit.jpg" width="240" alt="数据包列表，展示 SIP 与 H.264 数据包摘要"></a> | <a href="assets/images/Screenshot_2026-10-05-12-51-00-179_com.layeranalyzer.android-edit.jpg"><img src="assets/images/Screenshot_2026-10-05-12-51-00-179_com.layeranalyzer.android-edit.jpg" width="240" alt="数据包协议树，展开 SIP 与 SDP 字段"></a> | <a href="assets/images/Screenshot_2026-10-05-13-04-58-044_com.layeranalyzer.android-edit.jpg"><img src="assets/images/Screenshot_2026-10-05-13-04-58-044_com.layeranalyzer.android-edit.jpg" width="240" alt="数据包字节视图，展示十六进制与 ASCII 内容"></a> |

| 洞察与分析工具 | VPN 流量抓取 | 视频预览 |
|:---:|:---:|:---:|
| <a href="assets/images/Screenshot_2026-10-05-13-03-30-323_com.layeranalyzer.android-edit.jpg"><img src="assets/images/Screenshot_2026-10-05-13-03-30-323_com.layeranalyzer.android-edit.jpg" width="240" alt="洞察页面，展示文件概况、场景模板和协议分析工具"></a> | <a href="assets/images/Screenshot_2026-10-05-13-04-05-274_com.layeranalyzer.android-edit.jpg"><img src="assets/images/Screenshot_2026-10-05-13-04-05-274_com.layeranalyzer.android-edit.jpg" width="240" alt="VPN 流量快照，配置应用范围、自动停止和抓包大小上限"></a> | <a href="assets/images/Screenshot_2026-10-05-12-51-26-626_com.layeranalyzer.android-edit.jpg"><img src="assets/images/Screenshot_2026-10-05-12-51-26-626_com.layeranalyzer.android-edit.jpg" width="240" alt="RTP 视频预览，支持播放控制和跳转到关联数据包"></a> |

| AI 分析过程 | AI 分析报告 | AI 模型设置 |
|:---:|:---:|:---:|
| <a href="assets/images/Screenshot_2026-10-05-12-52-41-074_com.layeranalyzer.android.jpg"><img src="assets/images/Screenshot_2026-10-05-12-52-41-074_com.layeranalyzer.android.jpg" width="240" alt="AI 分析过程，展示媒体流分析的工具调用与进度"></a> | <a href="assets/images/Screenshot_2026-10-05-12-58-21-989_com.layeranalyzer.android-edit.jpg"><img src="assets/images/Screenshot_2026-10-05-12-58-21-989_com.layeranalyzer.android-edit.jpg" width="240" alt="AI 分析报告，包含媒体流结论、数据包引用和不确定性说明"></a> | <a href="assets/images/Screenshot_2026-10-05-13-00-32-735_com.layeranalyzer.android-edit.jpg"><img src="assets/images/Screenshot_2026-10-05-13-00-32-735_com.layeranalyzer.android-edit.jpg" width="240" alt="AI 模型设置，配置自定义供应商、重试次数和请求超时"></a> |

## 安装

从 [GitHub Releases](https://github.com/cheig/LayerAnalyzer/releases) 下载 ARM64 安装包及 SHA256SUMS，具体版本的验证范围见对应发布说明。本仓库提供完整应用源码。当前打包使用固定的 Wireshark 5.0.0-r1 原生库，开发构建入口见下文，历史基线与安全评估说明见 [安全维护评估](docs/wireshark-security-maintenance.md)。

应用内通过“偏好设置 → 关于 LayerAnalyzer”查看作者与项目地址，支持复制地址及打开项目仓库。

## 构建

需要 JDK 17、Android SDK 34、NDK `27.0.12077973`、CMake `3.22.1` 和 Python 3.10+。可通过 Android Studio 的 SDK Manager 安装 Android 工具链。设置 `ANDROID_HOME`，或在未跟踪的 `local.properties` 中指定 `sdk.dir`。

默认构建还需要 [Go 1.27.2](native_go/tlsbridge/REBUILD.md)。将其加入 `PATH` 或向 Gradle 传入 `-PlayanalyzerTlsGo=<Go 可执行文件的绝对路径>`。仅需被动解密时可使用 `-PlayanalyzerEnableTls=false` 构建，不需要 Go。

```powershell
git clone https://github.com/cheig/LayerAnalyzer.git
cd LayerAnalyzer
python tools/fetch_native_deps.py
.\gradlew.bat assembleDebug
```

Linux/macOS 使用 `./gradlew`。原生库下载脚本按 [依赖清单](native_build/native-deps.json) 校验压缩包及每个库的 SHA-256，无需 GitHub Token。所有隧道库源码已包含在仓库中，无需初始化子模块。

| 用途 | Windows 命令 | 产物 |
|---|---|---|
| ARM64 调试 | `.\gradlew.bat assembleDebug` | `app/build/outputs/apk/debug/app-debug.apk` |
| x86_64 模拟器 | `.\gradlew.bat assembleEmulator` | `app/build/outputs/apk/emulator/app-emulator.apk` |
| 安装 ARM64 调试版 | `.\gradlew.bat installDebug` | 安装到已连接设备 |
| 安装模拟器版 | `.\gradlew.bat installEmulator` | 安装到 x86_64 模拟器 |

调试构建使用开发机自己的默认 Android 调试密钥。正式构建通过环境变量配置签名，详见 [CONTRIBUTING.md](CONTRIBUTING.md)。不同签名的安装包不能直接覆盖更新。

固定依赖 Release 同时提供二进制 ZIP、完整原生源码、构建补丁、许可材料和 SHA256SUMS。下载无需 GitHub Token；持有该 ZIP 时也可运行 `python tools/fetch_native_deps.py --archive <ZIP路径>`，校验标准相同。

## 原生依赖与源码

Wireshark 及依赖的预编译库单独存放在 [LayerAnalyzer_libs](https://github.com/cheig/LayerAnalyzer_libs/releases/tag/wireshark-5.0.0-r1)。ZIP 约 182 MiB，包含 `arm64-v8a` 和 `x86_64` 两组库。

[对应源码清单](native_build/native-sources.json) 记录完整原生源码包的地址、校验值、上游版本与本地修改。源码包包含 Wireshark 5.0.0、libxml2 2.14.6、GLib、libgcrypt、libgpg-error、c-ares、libffi、PCRE2、zlib、libiconv 的源码，以及 Android 构建脚本和补丁。29 个 Wireshark 参考文件另外保留在 `app/src/main/cpp/third_party/wireshark-reference/`，不替代完整源码包。

原生依赖重建需要 Linux 或 WSL2 和 Linux 版 NDK。`wireshark-5.0.0-r1` 源码包已包含两项 Wireshark 5.0.0 Android 构建补丁及构建脚本，不要重复应用补丁。见 [重建步骤](CONTRIBUTING.md#原生依赖重建) 与 [原生来源](docs/native-provenance.md)。

## 验证与贡献

```powershell
.\gradlew.bat testDebugUnitTest lintDebug
node tools/golden_capture/generate_golden_captures.mjs --check
node tools/agent_metrics/summarize.mjs --check
.\native_build\verification\rtp\run_host_tests.ps1
```

工具自检需要 Node.js 18+；原生算法测试需要主机 C++ 编译器和 CMake。测试数据、可选外部样本和贡献方式见 [CONTRIBUTING.md](CONTRIBUTING.md)。安全问题请按 [SECURITY.md](SECURITY.md) 私下报告。

## 致谢与社区

感谢 [LINUX DO](https://linux.do/) 社区的技术交流与知识分享。

欢迎在 LINUX DO 交流技术与使用心得。关于 LayerAnalyzer 的问题反馈、功能建议和代码贡献，欢迎通过本项目的 [Issues](https://github.com/cheig/LayerAnalyzer/issues) 和 [Pull Requests](https://github.com/cheig/LayerAnalyzer/pulls) 参与。

## 许可证与使用范围

LayerAnalyzer 按 **GNU GPL 第 3 版（GPL-3.0）**发布，完整条款见 [LICENSE](LICENSE)。G.729 解码器 bcg729 默认开启；关闭 `-PlayanalyzerEnableG729=false` 只会禁用该编码器，不改变本项目许可证。iLBC 默认关闭，可通过 `-PlayanalyzerEnableIlbc=true` 启用。

Wireshark、GLib、spandsp、bcg729 等组件继续适用各自的许可证，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。分发修改后的程序或二进制时，请履行相应的源码和版权声明义务。

仅分析你有权访问的网络和数据。抓包、诊断日志及导出内容可能包含敏感信息；启用远程 AI 服务前请检查所选隐私模式。AI 分析应结合原始证据核实。本软件按许可证约定不提供担保。
