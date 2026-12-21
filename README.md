# QuickCleaner — Windows 后台冗余进程安全清理工具

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

轻量级纯 C# WPF Windows 桌面工具，无需额外运行时依赖，利用系统自带 `.NET Framework 4.x` 编译器即可一键构建。支持基于规则清理常见常驻后台与子进程（释放内存与 GPU 合成负载），同时严格保护 Windows 核心系统进程与自定义白名单服务。

## 核心功能

- **一键预设规则清理**：通过 JSON 规则匹配进程名、Windows 服务名或命令行关键字（如微信/QQ 内置网页子进程、远控画面捕获服务、本地解析服务等），自动记住上次勾选状态。
- **核心进程强保护**：内置并可扩展 `ProtectedProcesses` 白名单，防止误杀系统核心进程、终端与常驻关键服务。
- **分组内存/CPU 占用排行**：实时扫描高占用非受保护进程组，方便按需手动勾选清理。
- **桌面急救快捷操作**：支持一键重启资源管理器（Explorer）、释放渲染进程缓存等常用维护动作。
- **透明规则配置**：直接编辑本地 `config.json` 即可增删保护进程或预设规则，保存后点击“刷新扫描”立即生效。

## 构建与使用

1. 将示例配置复制为本地配置文件（可选，未创建时自动回退读取 `config.example.json`）：
   ```powershell
   Copy-Item .\config.example.json .\config.json
   ```
2. 按需编辑 `config.json` 中的 `ProtectedProcesses`、`PresetRules` 和可选路径项。
3. 运行构建脚本生成 `QuickCleaner.exe`：
   ```cmd
   build.bat
   ```
4. 如需重新生成程序图标，可运行：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\generate_icon.ps1
   ```
5. 双击 `QuickCleaner.exe` 运行（因涉及停止 Windows 服务及高权限进程扫描，程序通过 `app.manifest` 请求管理员权限）。

## 本地配置文件说明

以下本地文件已通过 `.gitignore` 排除，避免泄露个人环境路径与规则偏好：
- `config.json`：本机保护进程白名单与预设清理规则。
- `selection_state.json`：上次勾选的清理项记录。
