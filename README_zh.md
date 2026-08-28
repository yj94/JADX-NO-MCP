# JADX-NO-MCP

## [English README](README.md)

JADX-NO-MCP 是一个面向 APK 逆向分析的桌面端和命令行辅助工具。它将 JADX 反编译、可选 apktool Smali 导出、Java 调用图、Native `.so` 符号分析、加固检测以及适合 AI 阅读的 Markdown 报告整合到一个流程中。

本项目适合安全研究人员使用，目标是生成一个紧凑、结构化的导出目录，既方便人工审计，也方便交给 AI 辅助分析，而不是把整个反编译 APK 一次性塞进上下文。

## 功能特性

- 支持 GUI 和 CLI 两种模式
- 内置 JADX 反编译能力
- 可选 apktool Smali 导出
- 在高成本反编译前提前检测 APK 加固/保护壳
- Manifest、权限、Deep Link、SDK、URL/IP、危险 API、硬编码密钥扫描
- Java 方法索引和 caller/callee 调用关系
- Native `.so` 分析，并按 ABI 去重
- 以 JNI 函数为中心的 Native Markdown 输出
- 在本机存在 `llvm-objdump` 或 `objdump` 时提取轻量 JNI CFG
- 输出 `ai_context.md`、`file_index.md` 等适合 AI 读取的上下文文件

## 环境要求

- Python 3.9+
- Java JDK 11+
- Windows、Linux 或 macOS

项目内置工具：

- `bin/jadx` / `bin/jadx.bat`
- `lib/jadx-1.5.5-all.jar`
- `lib/apktool.jar`

可选 Python 依赖：

```bash
pip install ttkbootstrap
```

可选系统工具：

```bash
llvm-objdump --version
objdump --version
```

`llvm-objdump` 或 `objdump` 只用于 Native JNI CFG 反汇编。没有这些工具时，Native 报告仍会输出 JNI 符号、导入、导出和风险标记。

## 快速开始

启动 GUI：

```bash
python jadx_ai_analyzer.py
```

命令行分析单个 APK：

```bash
python jadx_ai_analyzer.py target.apk
```

批量分析目录中的 APK：

```bash
python jadx_ai_analyzer.py apk_dir --batch
```

指定输出目录：

```bash
python jadx_ai_analyzer.py target.apk -o export_for_ai
```

跳过安全扫描：

```bash
python jadx_ai_analyzer.py target.apk --no-scan
```

跳过 Native `.so` 分析：

```bash
python jadx_ai_analyzer.py target.apk --no-so
```

跳过 Smali 导出：

```bash
python jadx_ai_analyzer.py target.apk --no-smali
```

说明：当前 CLI 参数 `--no-smali` 表示跳过 Smali 导出。Smali 导出可在 GUI 中通过选项开启。

## CLI 参数

```text
apk                  APK 文件路径；配合 --batch 时为 APK 目录
-o, --output         输出目录，默认 export_for_ai
--jadx               指定 JADX 可执行文件路径
--cfr                指定 cfr.jar 完整路径（默认自动查找 bin/cfr.jar）
--decompiler         反编译器策略: auto(默认, jar/class 优先 CFR 退 JADX) / cfr / jadx
--batch              批量分析目录中的所有 .apk 文件
--no-smali           跳过 Smali 导出
--no-scan            跳过安全扫描
--no-so              跳过 Native .so 分析
```

## 分析流程

1. 提前检测加固/保护壳
2. JADX 反编译
3. 可选 Smali 导出
4. 提取 Native 库
5. 提取基础元数据
6. 安全扫描
7. Java 调用图构建
8. Native `.so` 分析
9. 导出 AI 友好的报告

在 GUI 模式下，如果检测到已知加固/保护壳，会弹出确认框询问是否继续。选择 `No` 会在高成本反编译继续之前停止分析。

## 输出结构

每次分析会在指定输出目录下生成带时间戳的目录：

```text
export_for_ai/
  appname_YYYYMMDD_HHMMSS/
    ai_context.md
    file_index.md
    report.json
    sources/
    resources/
    lib/
    methods/
    native_analysis/
    security/
```

重要文件：

- `ai_context.md` - 顶层 AI 可读分析摘要
- `file_index.md` - 紧凑的文件导航索引
- `report.json` - 结构化发现结果
- `methods/*.jsonl` - 按类拆分的方法调用图记录
- `native_call_chain.md` - JNI/Native 摘要
- `native_method_index.md` - Java native 方法声明和 callers
- `native_analysis/*_functions.md` - 以 JNI 为中心的 Native 符号和 CFG 摘要
- `security/packer.md` - 按厂商分组的加固/保护壳命中详情
- `security/permissions.md` - Android 权限结果
- `security/urls_extracted.md` - 提取到的 URL 和 IP

## Native 分析

对于同一个 `.so` 同时出现在多个 ABI 目录的 APK，工具会按库名去重，只选择一个 ABI 版本分析，优先级如下：

```text
x86_64 > x86 > arm64-v8a > armeabi-v7a > other
```

JNI 函数报告重点包括：

- JNI 入口点
- 映射到的 Java 类和方法
- 符号地址和大小
- 从 objdump 输出解析出的调用边和跳转边
- `dlopen`、`dlsym`、`ptrace`、`syscall`、`system` 等风险导入

性能保护策略：

- 不进行整库 objdump fallback
- 每个 `.so` 最多尝试 20 个 JNI CFG
- 超过 30 MB 的 `.so` 跳过 CFG 反汇编
- 超过 2 MB 的反汇编输出直接跳过
- objdump 设置超时限制

## 加固检测

加固检测会在反编译前执行。它基于 ApkCheckPack 风格的规则扫描 APK zip 条目和 DEX 内容：

- Native 精确路径
- Native 库文件名
- Asset 或特殊文件路径
- 正则路径匹配
- DEX 字符串或 Java 类特征

命中结果会导出到：

```text
security/packer.md
```

## AI 使用建议

给 AI 辅助分析时，建议先读：

```text
file_index.md
ai_context.md
security/packer.md
native_call_chain.md
```

再按需深入：

```text
methods/*.jsonl
native_analysis/*_functions.md
security/*.md
```

报告会尽量避免大段分隔线和冗长说明，以减少 token 消耗。

## 局限性

- 静态分析无法完整解析动态注册、加密 DEX、反射和运行时加载代码。
- Native CFG 依赖导出的 JNI 符号和本机 objdump 支持。
- 加固检测基于签名规则，可能存在误报或漏报。
- 对重度混淆 APK，JADX 反编译结果可能不完整或不准确。

## 法律声明

请仅在你拥有、被授权分析或依法允许检查的 APK 上使用本工具。

## References

- https://github.com/moyuwa/ApkCheckPack/
- https://github.com/bstee615/tree-climber
- https://github.com/P4nda0s/IDA-NO-MCP
