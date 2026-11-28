'use strict';
/**
 * Electron preload：以最小表面积向渲染层暴露 IPC 通道。
 * 渲染层得到 window.__QK_IP__，electron-bridge.js 据此构造完整的 window.qk。
 * 开启 contextIsolation / sandbox，符合 Electron 26 的安全默认。
 */
const { contextBridge, ipcRenderer } = require('electron');

/** 事件白名单：只转发内核确实会推送的事件名。 */
const EVENTS = new Set([
  'qk:toast',
  'qk:transfer-update',
  'qk:auth-changed',
  'qk:chat-event',
  'qk:update-progress',
  'tauri://drag-drop',
  'tauri://drag-enter',
  'tauri://drag-leave',
]);

contextBridge.exposeInMainWorld('__QK_IP__', {
  /** 调用后端方法：method + params -> { ok, value } 或 reject(error)。 */
  call(method, params) {
    return ipcRenderer.invoke('qk:call', { method, params: params || {} }).then((res) => {
      if (res && res.ok) return res.value;
      const error = (res && res.error) || { code: 'UNKNOWN', message: '操作失败' };
      throw error;
    });
  },

  /** 订阅后端事件，返回取消订阅函数。 */
  listen(event, callback) {
    if (typeof callback !== 'function' || !EVENTS.has(event)) return function () {};
    const channel = 'qk:event:' + event;
    const handler = (_evt, payload) => {
      try { callback(payload); } catch (_) { /* 隔离订阅方异常 */ }
    };
    ipcRenderer.on(channel, handler);
    let disposed = false;
    return function () {
      if (disposed) return;
      disposed = true;
      ipcRenderer.removeListener(channel, handler);
    };
  },
});
