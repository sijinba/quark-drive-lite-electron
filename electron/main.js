'use strict';
/**
 * Electron 26 主进程。
 *
 * 职责：
 *  1. spawn headless quark-bridge 子进程，用逐行 JSON 协议通信；
 *  2. 把渲染层的 qk:call 请求转发给 bridge，并把响应回给渲染层；
 *  3. 接收 bridge 的事件推送与宿主请求（对话框 / 登录 / 打开文件）；
 *  4. 用 Electron 原生能力实现这些宿主请求；
 *  5. 管理扫码登录窗口并抓取 quark.cn Cookie。
 *
 * 兼容性：Electron 26.x 是最后一个支持 macOS 10.13 / 10.14 的大版本。
 */
const path = require('node:path');
const fs = require('node:fs');
const { app, BrowserWindow, ipcMain, dialog, shell, session } = require('electron');
const { spawn } = require('node:child_process');

const APP_VERSION = require('./package.json').version;
const RES_ROOT = __dirname; // electron/ 目录

let mainWindow = null;
let loginWindow = null;
let bridge = null;
let bridgeReady = false;

// ---- bridge 请求/响应关联表 ----
let nextCallId = 1;
const pending = new Map(); // id -> { resolve, reject }

// ---- 宿主请求等待表（bridge -> Electron）----
const hostWaiters = new Map(); // hostId -> { resolve, reject }

/** 向 bridge 写入一行 JSON-RPC 请求，返回 Promise<value>。 */
function bridgeCall(method, params) {
  return new Promise((resolve, reject) => {
    if (!bridge || !bridge.stdin || bridge.stdin.destroyed) {
      reject({ code: 'BRIDGE_CLOSED', message: '内核进程未运行' });
      return;
    }
    const id = nextCallId++;
    pending.set(id, { resolve, reject });
    const line = JSON.stringify({ id, method, params: params || {} }) + '\n';
    bridge.stdin.write(line, (err) => {
      if (err) {
        pending.delete(id);
        reject({ code: 'BRIDGE_WRITE', message: String(err) });
      }
    });
  });
}

/** 回应 bridge 的宿主请求。 */
function answerHost(hostId, value) {
  if (!bridge || !bridge.stdin || bridge.stdin.destroyed) return;
  bridge.stdin.write(JSON.stringify({ id: hostId, hostResult: value === undefined ? null : value }) + '\n');
}
function failHost(hostId, code, message) {
  if (!bridge || !bridge.stdin || bridge.stdin.destroyed) return;
  bridge.stdin.write(JSON.stringify({ id: hostId, hostError: { code, message } }) + '\n');
}

/** 把 bridge 事件广播到所有渲染进程。 */
function broadcastEvent(event, payload) {
  for (const win of BrowserWindow.getAllWindows()) {
    if (win.webContents && !win.webContents.isDestroyed()) {
      win.webContents.send('qk:event:' + event, payload);
    }
  }
}

// ---- 解析 bridge stdout 的逐行输出 ----
function handleBridgeLine(line) {
  let msg;
  try { msg = JSON.parse(line); } catch (_) { return; }

  if (msg && typeof msg.id === 'number' && Object.prototype.hasOwnProperty.call(msg, 'ok')) {
    const waiter = pending.get(msg.id);
    if (!waiter) return;
    pending.delete(msg.id);
    if (msg.ok) waiter.resolve(msg.value);
    else waiter.reject(msg.error || { code: 'UNKNOWN', message: '操作失败' });
    return;
  }

  if (msg && msg.event) {
    broadcastEvent(msg.event, msg.payload);
    return;
  }

  if (msg && typeof msg.id === 'number' && msg.host) {
    handleHostRequest(msg.id, msg.host, msg.params || {});
    return;
  }
}

// ---- 处理 bridge 委托给 Electron 的原生操作 ----
async function handleHostRequest(hostId, method, params) {
  try {
    if (method === 'app.quit') {
      answerHost(hostId, true);
      app.quit();
      return;
    }
    if (method === 'dialog.pickFiles') {
      const props = ['openFile', 'multiSelections'];
      const r = await dialog.showOpenDialog(mainWindow, { properties: props });
      answerHost(hostId, r.canceled ? [] : r.filePaths);
      return;
    }
    if (method === 'dialog.pickDirs') {
      const r = await dialog.showOpenDialog(mainWindow, {
        properties: ['openDirectory', 'multiSelections'],
      });
      answerHost(hostId, r.canceled ? [] : r.filePaths);
      return;
    }
    if (method === 'dialog.saveDir') {
      const opts = { properties: ['openDirectory', 'createDirectory'] };
      if (params.defaultPath) opts.defaultPath = params.defaultPath;
      const r = await dialog.showOpenDialog(mainWindow, opts);
      answerHost(hostId, r.canceled ? null : r.filePaths[0]);
      return;
    }
    if (method === 'dialog.confirm') {
      const r = await dialog.showMessageBox(mainWindow, {
        type: 'question',
        buttons: ['取消', '确定'],
        defaultId: 1,
        cancelId: 0,
        title: params.title || '确认操作',
        message: params.message || '',
        detail: params.detail || '',
      });
      answerHost(hostId, r.response === 1);
      return;
    }
    if (method === 'dialog.openPath' || method === 'dialog.showInFolder') {
      const p = params.path || '';
      if (!p || !fs.existsSync(p)) {
        failHost(hostId, 'NOT_FOUND', '本地路径不存在');
        return;
      }
      const ok = method === 'dialog.showInFolder'
        ? await shell.showItemInFolder(p)
        : await shell.openPath(p).then(() => true, () => false);
      if (!ok && method !== 'dialog.showInFolder') {
        failHost(hostId, 'SYSTEM', '无法打开路径');
        return;
      }
      answerHost(hostId, null);
      return;
    }
    if (method === 'auth.login') {
      const outcome = await runLoginWindow();
      if (!outcome || !outcome.auth) {
        failHost(hostId, 'ABORTED', '登录已取消');
        return;
      }
      // runLoginWindow 内已完成 cookie 校验与会话写入，直接回传 auth
      answerHost(hostId, outcome.auth);
      return;
    }
    failHost(hostId, 'INVALID_ARG', '未知宿主操作: ' + method);
  } catch (err) {
    failHost(hostId, 'HOST_ERROR', String(err && err.message ? err.message : err));
  }
}

// ---- 扫码登录窗口 ----
function normalizeCookie(c) {
  return {
    name: c.name,
    value: c.value,
    domain: c.domain || '',
    path: c.path || '/',
    httpOnly: !!c.httpOnly,
    secure: !!c.secure,
    hostOnly: c.hostOnly === true,
    sameSite: c.sameSite || 'unspecified',
    expires: c.expirationDate && c.expirationDate > 0 ? Math.floor(c.expirationDate) : undefined,
  };
}

function runLoginWindow() {
  return new Promise((resolve) => {
    if (loginWindow && !loginWindow.isDestroyed()) {
      loginWindow.focus();
      // 复用进行中的登录：简单起见拒绝重入
      resolve(null);
      return;
    }
    const win = new BrowserWindow({
      width: 1000,
      height: 760,
      title: '登录夸克网盘 · 扫码后自动返回',
      webPreferences: {
        nodeIntegration: false,
        contextIsolation: true,
        sandbox: true,
        partition: 'qk-login',
      },
    });
    loginWindow = win;
    let done = false;
    let lastHeader = '';
    const deadline = Date.now() + 5 * 60 * 1000;
    let ticker = null;

    const finish = async (outcome) => {
      if (done) return;
      done = true;
      if (ticker) clearInterval(ticker);
      try {
        if (!win.isDestroyed()) {
          await win.webContents.session.clearStorageData();
          win.close();
        }
      } catch (_) {}
      loginWindow = null;
      resolve(outcome || null);
    };

    win.on('closed', () => {
      if (!done) finish(null);
      loginWindow = null;
    });

    win.webContents.on('will-navigate', (evt, url) => {
      try {
        const u = new URL(url);
        const ok = u.protocol === 'https:' &&
          (u.hostname === 'quark.cn' || u.hostname.endsWith('.quark.cn') ||
           u.hostname === 'uc.cn' || u.hostname.endsWith('.uc.cn'));
        if (!ok) evt.preventDefault();
      } catch (_) { evt.preventDefault(); }
    });

    win.loadURL('https://pan.quark.cn/').catch(() => finish(null));

    ticker = setInterval(async () => {
      if (done || Date.now() > deadline) { finish(null); return; }
      try {
        const all = await win.webContents.session.cookies.get({ domain: '.quark.cn' });
        const cookies = all.filter((c) => {
          const d = (c.domain || '').replace(/^\./, '').toLowerCase();
          return d === 'quark.cn' || d.endsWith('.quark.cn');
        }).map(normalizeCookie);
        if (!cookies.length) return;
        // 用 cookie 头指纹判断是否有变化，避免无意义地重复校验
        const header = cookies
          .filter((c) => !c.expires || c.expires > Math.floor(Date.now() / 1000))
          .slice()
          .sort((a, b) => a.name.localeCompare(b.name))
          .map((c) => c.name + '=' + c.value)
          .join('; ');
        if (!header || header === lastHeader) return;
        lastHeader = header;
        // 尝试用当前 cookie 校验登录态；成功即返回（校验与会话写入只在此处发生）
        try {
          const auth = await bridgeCall('auth.submitCookies', { cookies });
          if (auth && (auth.loggedIn || auth.identified)) {
            finish({ cookies, auth });
          }
        } catch (_) {
          // 尚未扫码成功或 cookie 未就绪，继续轮询
        }
      } catch (_) {}
    }, 1500);
  });
}

// ---- 启动 bridge 子进程 ----
function startBridge() {
  const binName = process.platform === 'win32' ? 'quark-bridge.exe' : 'quark-bridge';
  // 打包后 bridge 由 electron-packager 的 extra-resource 放到 Resources 根目录；
  // 开发模式（未打包）从 ./bin/ 读取。两处都尝试。
  const packaged = path.join(process.resourcesPath || RES_ROOT, binName);
  const dev = path.join(RES_ROOT, 'bin', binName);
  const bin = fs.existsSync(packaged) ? packaged : dev;
  const profile = app.getPath('userData');
  bridge = spawn(bin, [], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, QK_PROFILE_DIR: profile },
  });
  bridgeReady = false;

  let buf = '';
  bridge.stdout.setEncoding('utf8');
  bridge.stdout.on('data', (chunk) => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line) handleBridgeLine(line);
    }
  });
  bridge.stderr.setEncoding('utf8');
  bridge.stderr.on('data', (chunk) => process.stderr.write('[bridge] ' + chunk));
  bridge.on('error', (err) => {
    bridgeReady = false;
    app.dialog && app.dialog.showErrorBox && app.dialog.showErrorBox('内核启动失败', String(err));
    console.error('[main] bridge spawn error', err);
  });
  bridge.on('exit', (code) => {
    bridgeReady = false;
    // 拒绝所有在途调用
    for (const [, w] of pending) w.reject({ code: 'BRIDGE_EXIT', message: '内核进程已退出(' + code + ')' });
    pending.clear();
    if (!app.isQuitting) {
      console.error('[main] bridge exited unexpectedly with code', code);
    }
  });

  // 等 bridge 初始化完成再显示主窗口：探测 app.info（最多重试 ~6 秒，避免无限卡住导致只有菜单栏）
  return new Promise((resolve) => {
    let tries = 0;
    const tryReady = async () => {
      if (app.isQuitting) { resolve(false); return; }
      try {
        await bridgeCall('app.info');
        bridgeReady = true;
        resolve(true);
      } catch (_) {
        if (++tries >= 30) {
          console.error('[main] bridge not ready after 30 tries, giving up');
          resolve(false);
          return;
        }
        setTimeout(tryReady, 200);
      }
    };
    setTimeout(tryReady, 150);
  });
}

// ---- 创建主窗口 ----
function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1200,
    height: 780,
    minWidth: 760,
    minHeight: 520,
    title: '夸克网盘 · 极简版',
    webPreferences: {
      preload: path.join(RES_ROOT, 'preload.js'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
    },
    show: false,
  });
  mainWindow.loadFile(path.join(RES_ROOT, 'renderer', 'index.html'));
  mainWindow.once('ready-to-show', () => {
    // 渲染层启动时读资料目录，稍作延迟显示以覆盖首屏
    mainWindow.show();
  });
  mainWindow.on('closed', () => { mainWindow = null; });
}

// ---- IPC：渲染层调用转发给 bridge ----
ipcMain.handle('qk:call', async (_evt, payload) => {
  const method = (payload && payload.method) || '';
  const params = (payload && payload.params) || {};
  try {
    const value = await bridgeCall(method, params);
    return { ok: true, value };
  } catch (err) {
    return { ok: false, error: normalizeError(err) };
  }
});

function normalizeError(err) {
  if (err && typeof err === 'object' && typeof err.code === 'string') {
    return { code: err.code, message: err.message || '操作失败',
      bizCode: err.bizCode, httpStatus: err.httpStatus };
  }
  if (typeof err === 'string') return { code: 'UNKNOWN', message: err };
  return { code: 'UNKNOWN', message: '操作失败' };
}

// ---- 应用生命周期 ----
app.whenReady().then(async () => {
  // 若上次异常退出留下陈旧的 app.lock 占用（残留 bridge 进程），先清理。
  clearStaleLock();
  // CSP 中 connect-src 只允许 ipc:/ipc.localhost；file:// 加载不触发网络请求
  const ok = await startBridge();
  createWindow();
  if (!ok) {
    // 内核没起来也要显示窗口，让用户看到错误而不是只有菜单栏
    mainWindow.webContents.once('did-finish-load', () => {
      mainWindow.webContents.insertCSS('body::before{content:"内核启动失败，请完全退出应用后重试，或联系支持";display:block;padding:16px;background:#ffe6e6;color:#900;font:16px sans-serif;z-index:99999;position:fixed;top:0;left:0;right:0}');
    });
  }

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

/** 清理上一次异常退出遗留的 bridge 进程和 app.lock：
 *  bridge 持有锁时会把自身 PID 写入 app.lock.pid。启动时若发现该 PID 对应的进程
 *  仍存活，判定为上次残留的孤儿 bridge（本应用绝不允许两个实例同时运行），直接
 *  kill 掉并清理锁文件；若进程已死则只需清理陈旧的锁标记。 */
function clearStaleLock() {
  try {
    const profile = app.getPath('userData');
    const pidFile = path.join(profile, 'app.lock.pid');
    if (!fs.existsSync(pidFile)) return;
    const pid = parseInt(fs.readFileSync(pidFile, 'utf8').trim(), 10);
    if (!pid || pid === process.pid) return;
    // 上次残留的 bridge 若还活着，先杀掉，释放文件锁
    try {
      process.kill(pid, 'SIGTERM');
      console.log('[main] killed stale bridge pid=' + pid);
    } catch (_) {
      // ESRCH：进程已不存在，属正常情况
    }
    // 给内核一点时间释放锁（同步等待最多 ~300ms）
    const waitUntil = Date.now() + 300;
    while (Date.now() < waitUntil) {
      let alive = false;
      try { process.kill(pid, 0); alive = true; } catch (_) {}
      if (!alive) break;
      // 忙等一小会儿；Node 单线程下用 Atomics.wait 避免占用事件循环
      try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30); } catch (_) {}
    }
    // 无论进程是否已退出，都清理锁标记文件；flock 会随进程退出自动释放
    try { fs.unlinkSync(pidFile); } catch (_) {}
  } catch (e) {
    console.error('[main] clearStaleLock error', e);
  }
}

app.on('before-quit', () => {
  app.isQuitting = true;
  // 同步通知 bridge 退出（不再用 unref 的延迟定时器，避免主进程先退出导致 bridge 变孤儿持有锁）
  if (bridge && bridge.stdin && !bridge.stdin.destroyed) {
    try {
      bridge.stdin.write(JSON.stringify({ id: nextCallId++, method: 'app.quit', params: {} }) + '\n');
    } catch (_) {}
  }
  // 兜底：给 bridge 一点时间优雅退出，然后强制 kill（此定时器在主进程退出前会执行）
  if (bridge && !bridge.killed) {
    const b = bridge;
    const t = setTimeout(() => { try { b.kill(); } catch (_) {} }, 800);
    // 不 unref：让主进程至少存活到 bridge 被杀死
  }
});

app.on('will-quit', () => {
  // 最后一道保险：任何情况下退出都强杀 bridge
  if (bridge && !bridge.killed) {
    try { bridge.kill(); } catch (_) {}
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
