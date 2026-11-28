# 夸克网盘极简版 · macOS 10.13 兼容构建（Electron 26 + Rust Bridge）

本目录是基于原 Tauri 2 项目改造的 **macOS 10.13（High Sierra）可运行版本**。原项目最低要求 macOS 11.0，无法在 10.13 上运行；本改造通过替换 GUI 层解决该问题。

## 为什么能跑在 10.13

| 层      | 原方案                             | 本方案                                       | 10.13 兼容性                                      |
| ------ | ------------------------------- | ----------------------------------------- | ---------------------------------------------- |
| GUI 外壳 | Tauri 2（要求 macOS 11+）           | **Electron 26.6.10**                      | ✅ Electron 26 是最后一个支持 10.13/10.14 的大版本（27 起放弃） |
| 业务内核   | Tauri 命令（`main.rs`）             | **headless `quark-bridge`** 进程            | ✅ 纯 Rust，`MACOSX_DEPLOYMENT_TARGET=10.13`      |
| 通信     | Tauri IPC                       | **stdio JSON-RPC** ↔ Electron IPC         | ✅ 与系统版本无关                                      |
| 前端     | `tauri-bridge.js` → `window.qk` | **`electron-bridge.js` → 同名 `window.qk`** | ✅ 前端一个字不用改（86 个方法契约完全一致）                       |

核心业务逻辑（登录加密、文件浏览、并发传输、回收站、云解压、Agent/对话、可选反馈服务）100% 复用原 `quark-core` / `quark-transfer` / `quark-agent`，没有重写。

## 架构

```
┌────────────────────────── Electron 26 应用 ───────────────────────────┐
│  渲染进程 (renderer/)                                                  │
│    index.html + api.js + app.js + electron-bridge.js                   │
│        │ window.qk.call(method, params)                                │
│        ▼                                                               │
│  preload.js  (contextBridge 注入 __QK_IP__)                            │
│        │ ipcRenderer.invoke('qk:call')                                  │
│        ▼                                                               │
│  主进程 (main.js)  ──stdio JSON-RPC──▶  quark-bridge (headless Rust)    │
│    · 原生对话框 / 打开文件                 ◀── host 请求                 │
│    · 扫码登录窗口 + Cookie 抓取           ◀── event 推送                 │
│    · 事件广播到渲染层                                                   │
└────────────────────────────────────────────────────────────────────────┘
```

## 目录结构

```
quark-drive-lite-electron/
├── quark-bridge/            # 新增：headless stdio JSON-RPC 桥接二进制
│   ├── Cargo.toml
│   └── src/main.rs
├── electron/                # 新增：Electron 26 外壳
│   ├── main.js              # 主进程：spawn bridge、IPC、对话框、登录窗口
│   ├── preload.js           # 安全注入 window.__QK_IP__
│   ├── package.json         # 固定 electron@26.6.10
│   ├── verify-contract.js   # 契约自检（86 方法一致性）
│   ├── renderer/            # 前端副本（仅 tauri-bridge → electron-bridge 一处改动）
│   ├── icons/               # 应用图标
│   └── bin/                 # 构建时放入 quark-bridge 二进制
├── build-macos-1013.sh      # 一键构建脚本（在 Mac 上运行）
├── .github/workflows/
│   └── build-macos-1013.yml # CI：macos-13/14 runner 构建 + 验证 + 产物
├── crates/                  # 原业务内核（未改动）
├── Cargo.toml               # 已加入 quark-bridge 成员
└── README-10.13.md          # 本文档
```

## 构建方法

### 方法一：GitHub Actions（推荐，无需自己的 Mac）

1. 把本目录内容作为仓库推送到 GitHub。
2. 在 Actions 页手动触发 `Build macOS 10.13 compatible app`，或直接推送 `v*` 标签。
3. 构建完成后从 Artifact（或 Release）下载 `QuarkDriveLite-1.2.0-macOS-x64.zip`。

CI 使用 `macos-13`（Intel）runner 构建 x64 包——该 runner 的 SDK 支持把二进制部署目标设为 10.13。

### 方法二：在自己 Mac 上构建

```sh
# 需安装 Rust stable、Node.js 20+
chmod +x build-macos-1013.sh
./build-macos-1013.sh
# 产物：dist-electron/QuarkDriveLite-1.2.0-macOS-x64.zip
```

脚本会：

1. 用 `MACOSX_DEPLOYMENT_TARGET=10.13` 编译 `quark-bridge` 并校验 Mach-O 最低版本；
2. `npm install` 安装 Electron 26；
3. 用 electron-packager 打包 `.app`，把 bridge 放入 `Contents/Resources/`；
4. ad-hoc 签名、校验架构、生成 ZIP 与 SHA256。

## 安装与运行（10.13 上）

1. 解压 ZIP，把「夸克网盘极简版.app」拖入「应用程序」（或直接双击运行）。
2. 首次打开若提示「无法验证开发者」（开源未签名构建），在终端执行：
   ```sh
   xattr -dr com.apple.quarantine "/Applications/夸克网盘极简版.app"
   ```
3. 登录后正常使用。登录走独立扫码窗口，Cookie 由 Electron 安全抓取后交给 Rust 内核加密保存。

## 已知取舍

- **ad-hoc 签名**：开源构建无 Developer ID，不能公证；用户需按上面命令去除隔离属性。要做正式分发请配置 Apple Developer 证书并修改 `codesign` 参数。
- **拖拽本地文件**：Electron 版与 Tauri 版一样，Web File 对象不含完整路径，拖拽上传依赖原生路径事件；当前优先使用「选择文件」对话框。
- **CPU 架构**：x64 包用于 Intel Mac 和 10.13；Apple Silicon 请用 `MACOS_ARCH=arm64`（但 arm64 Mac 无法安装 10.13，属预留）。

## 本地已验证

本改造在 Linux 沙箱完成以下验证（无需 macOS）：

| 验证项                                                        | 结果             |
| ---------------------------------------------------------- | -------------- |
| `cargo build -p quark-bridge`                              | ✅ 编译通过         |
| `node --check` 全部 JS 文件                                    | ✅ 通过           |
| `window.qk` 契约一致性（Electron vs Tauri）                       | ✅ 86/86 方法完全一致 |
| bridge 协议端到端（app.info / auth.status / settings.get / 事件推送） | ✅ 通过           |
| dialog 宿主请求双向 RPC 往返                                       | ✅ 通过           |

最终 `.app` 打包与 10.13 真机运行需在 macOS/CI 完成（Linux 无法产出 macOS 二进制）。
