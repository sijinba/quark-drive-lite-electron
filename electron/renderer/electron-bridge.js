'use strict';
/**
 * Electron 版桥接：与 src/renderer/tauri-bridge.js 暴露完全相同的 window.qk 契约。
 * 唯一区别：底层调用经 preload 注入的 window.__QK_IP__ 转发到主进程，
 * 主进程再与 headless quark-bridge 进程通信。渲染层代码零改动。
 */
(function (global) {
  if (global.qk) return;
  var ipc = global.__QK_IP__;
  if (!ipc || typeof ipc.call !== 'function') return;

  function call(method, params) {
    return ipc.call(method, params || {}).catch(function (error) {
      if (typeof error === 'string') {
        try { error = JSON.parse(error); } catch (_) { error = { message: error }; }
      }
      var descriptor = error && typeof error === 'object' ? error : {};
      throw Object.assign({ code: 'UNKNOWN', message: '操作失败' }, descriptor);
    });
  }
  function method(name, key) {
    return function (value) {
      var params = key ? {} : (value || {});
      if (key && value !== undefined) params[key] = value;
      return call(name, params);
    };
  }
  function listen(name, callback) {
    if (typeof callback !== 'function') return function () {};
    return ipc.listen(name, callback);
  }
  var platform = /Mac/i.test(global.navigator.platform) ? 'darwin' :
    (/Win/i.test(global.navigator.platform) ? 'win32' : 'linux');
  var api = {
    auth: {}, fs: {}, archive: {}, recycle: {}, transfer: {}, dialog: {}, settings: {},
    agent: {}, chat: {}, hub: {},
    platform: platform, runtime: 'electron',
    app: {
      quit: function () { return call('app.quit'); },
      info: function () { return call('app.info'); }
    },
    onToast: function (cb) { return listen('qk:toast', cb); },
    onTransferUpdate: function (cb) { return listen('qk:transfer-update', cb); }
  };
  ['status', 'verify', 'login', 'logout', 'quota', 'getUserInfo'].forEach(function (name) {
    api.auth[name] = method('auth.' + name);
  });
  api.auth.onChange = function (cb) { return listen('qk:auth-changed', cb); };
  ['list', 'search', 'mkdir', 'rename', 'move', 'copy', 'remove', 'taskStatus', 'revertRevision', 'storageDetail'].forEach(function (name) {
    api.fs[name] = method('fs.' + name);
  });
  ['info', 'crumbs', 'dirDetail', 'revisions'].forEach(function (name) { api.fs[name] = method('fs.' + name, 'fid'); });
  ['rightTimes', 'targetDir'].forEach(function (name) { api.archive[name] = method('archive.' + name, 'fid'); });
  ['preview', 'unarchive'].forEach(function (name) { api.archive[name] = method('archive.' + name); });
  api.archive.queryTask = method('archive.queryTask', 'taskId');
  ['list', 'recover', 'remove'].forEach(function (name) { api.recycle[name] = method('recycle.' + name); });
  ['list', 'upload', 'download'].forEach(function (name) { api.transfer[name] = method('transfer.' + name); });
  ['pause', 'resume', 'retry', 'cancel', 'openItem'].forEach(function (name) {
    api.transfer[name] = method('transfer.' + name, 'id');
  });
  ['pauseAll', 'resumeAll', 'retryFailed'].forEach(function (name) {
    api.transfer[name] = method('transfer.' + name);
  });
  api.transfer.clear = method('transfer.clear', 'ids');
  api.transfer.onUpdate = api.onTransferUpdate;
  ['pickDirs', 'pickFiles', 'confirm'].forEach(function (name) { api.dialog[name] = method('dialog.' + name); });
  api.dialog.saveDir = method('dialog.saveDir', 'defaultPath');
  ['openPath', 'showInFolder'].forEach(function (name) { api.dialog[name] = method('dialog.' + name, 'path'); });
  // Electron 中 Web File 同样不含完整路径，拖拽路径改由主进程事件提供。
  api.dialog.getPathForFile = function () { return ''; };
  api.dialog.onFilesDropped = function (cb) { return listen('tauri://drag-drop', function (p) { if (p && Array.isArray(p.paths)) cb(p.paths); }); };
  api.dialog.onDragEnter = function (cb) { return listen('tauri://drag-enter', cb); };
  api.dialog.onDragLeave = function (cb) { return listen('tauri://drag-leave', cb); };
  api.settings.get = method('settings.get');
  api.settings.set = method('settings.set');
  ['status', 'enable', 'disable', 'rotate'].forEach(function (name) { api.agent[name] = method('agent.' + name); });
  api.agent.setScope = method('agent.updateScope');
  api.agent.journal = function (limit) {
    return call('agent.journal', { limit: Number(limit) || 20 }).then(function (res) {
      if (res && Array.isArray(res.records)) return res.records;
      if (Array.isArray(res)) return res;
      console.warn('[qk] agent.journal 返回形状异常', res);
      return [];
    });
  };
  api.agent.mcpConfig = function () { return call('agent.mcpConfig'); };
  api.agent.copyMcpConfig = function () { return call('agent.mcpConfig'); };
  ['status', 'saveConfig', 'clearConfig', 'test', 'models', 'clear'].forEach(function (name) {
    api.chat[name] = method('chat.' + name);
  });
  api.chat.history = function (limit) { return call('chat.history', { limit: Number(limit) || 100 }); };
  api.chat.send = function (text) { return call('chat.send', { text: String(text === undefined ? '' : text) }); };
  api.chat.onEvent = function (cb) { return listen('qk:chat-event', cb); };
  ['config', 'setOptIn', 'checkUpdate', 'downloadUpdate', 'sendTelemetry', 'submitFeedback', 'listFeedback', 'replyFeedback', 'logPreview', 'recordEvent'].forEach(function (name) {
    api.hub[name] = method('hub.' + name);
  });
  api.hub.onUpdateProgress = function (cb) { return listen('qk:update-progress', cb); };
  Object.keys(api).forEach(function (key) {
    if (api[key] && typeof api[key] === 'object') Object.freeze(api[key]);
  });
  global.qk = Object.freeze(api);
})(window);
