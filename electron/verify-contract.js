'use strict';
/**
 * 契约自检：确认 electron-bridge.js 暴露的 window.qk 方法形状
 * 与原 tauri-bridge.js 完全一致（方法名 + 事件订阅名）。
 * 在 Node 中用最小 DOM/window 桩加载两个脚本并比对，不需要 Electron/浏览器。
 */
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function makeWindow(withIpc) {
  const noop = () => function () {};
  const win = {
    navigator: { platform: 'MacIntel' },
    console,
    __TAURI__: undefined,
    Object,
    Array,
    Promise,
    JSON,
    Number,
    String,
    __events: [],
  };
  if (withIpc) {
    win.__QK_IP__ = {
      call: () => Promise.resolve(null),
      listen: (name) => { win.__events.push(name); return noop(); },
    };
  }
  win.window = win;
  win.global = win;
  return win;
}

function loadBridge(file, win) {
  const code = fs.readFileSync(file, 'utf8');
  vm.createContext(win);
  vm.runInContext(code, win);
  return win.qk;
}

function shape(obj, prefix = '') {
  const keys = [];
  for (const k of Object.keys(obj || {})) {
    const v = obj[k];
    if (v && typeof v === 'object') keys.push(...shape(v, prefix + k + '.'));
    else if (typeof v === 'function') keys.push(prefix + k);
  }
  return keys.sort();
}

const root = path.join(__dirname, 'renderer');
const repoRoot = path.resolve(__dirname, '..');

// 原 Tauri 版：注入假 __TAURI__ 以产出完整 qk 形状
const tauriWin = makeWindow(false);
tauriWin.__TAURI__ = {
  core: { invoke: () => Promise.resolve(null) },
  event: { listen: () => Promise.resolve(() => {}) },
};
const tauriQk = loadBridge(path.join(repoRoot, 'src/renderer/tauri-bridge.js'), tauriWin);

const electronWin = makeWindow(true);
const electronQk = loadBridge(path.join(root, 'electron-bridge.js'), electronWin);

const a = shape(tauriQk);
const b = shape(electronQk);
const onlyTauri = a.filter((k) => !b.includes(k));
const onlyElectron = b.filter((k) => !a.includes(k));

console.log('Tauri 方法数:', a.length);
console.log('Electron 方法数:', b.length);
if (onlyTauri.length) console.log('仅 Tauri 有:', onlyTauri);
if (onlyElectron.length) console.log('仅 Electron 有:', onlyElectron);

if (onlyTauri.length || onlyElectron.length) {
  console.error('❌ 契约不一致');
  process.exit(1);
}
console.log('✅ window.qk 方法契约完全一致');
