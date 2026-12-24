/* ActDesk web app.
 *
 * Talks to a self-hosted ActDesk agent:
 *   - GET {base}/health            -> machine status
 *   - POST {base}/mcp (JSON-RPC)   -> MCP tools/list and tools/call,
 *     with the bearer token from pairing.
 *
 * Everything degrades gracefully and honestly: tools that do not exist yet
 * (gui_foto, gui_pending_approvals, gui_approve, gui_cancel — part of the
 * desktop GUI layer, in development) produce a clear "in development"
 * message instead of an error wall.
 */
'use strict';

var LS_URL = 'actdesk.baseUrl';
var LS_TOKEN = 'actdesk.token';
var rpcId = 0;
var toolCache = null; // last tools/list result (array of tool objects)

function $(id) { return document.getElementById(id); }

function baseUrl() {
  return (localStorage.getItem(LS_URL) || '').replace(/\/+$/, '');
}
function token() { return localStorage.getItem(LS_TOKEN) || ''; }
function paired() { return !!baseUrl(); }

function setConn(state, text) {
  var el = $('conn-state');
  el.className = 'conn ' + state;
  el.textContent = text;
}

/* ---------- low-level calls ---------- */

function health() {
  return fetch(baseUrl() + '/health', {
    headers: { 'Authorization': 'Bearer ' + token() }
  }).then(function (r) {
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  });
}

/* Generic MCP JSON-RPC caller over fetch. */
function mcp(method, params) {
  rpcId += 1;
  return fetch(baseUrl() + '/mcp', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + token()
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: rpcId, method: method, params: params || {} })
  }).then(function (r) {
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }).then(function (doc) {
    if (doc && doc.error) {
      var e = new Error(doc.error.message || 'MCP error');
      e.rpcError = doc.error;
      throw e;
    }
    return doc ? doc.result : null;
  });
}

function listTools() {
  return mcp('tools/list', {}).then(function (result) {
    toolCache = (result && result.tools) || [];
    return toolCache;
  });
}

function hasTool(name) {
  if (!toolCache) return null; // unknown yet
  return toolCache.some(function (t) { return t.name === name; });
}

function callTool(name, args) {
  return mcp('tools/call', { name: name, arguments: args || {} });
}

/* Extract human-readable text from an MCP tools/call result. */
function resultText(result) {
  if (!result) return '(empty result)';
  if (Array.isArray(result.content)) {
    return result.content.map(function (c) {
      if (c.type === 'text') return c.text;
      if (c.type === 'image') return '[image: ' + (c.mimeType || 'image') + ']';
      return JSON.stringify(c);
    }).join('\n');
  }
  return JSON.stringify(result, null, 2);
}

function isMissingTool(err) {
  var s = ((err && err.message) || '') + ' ' + JSON.stringify((err && err.rpcError) || {});
  return /not found|unknown tool|no such tool|method not found|-32601|-32602/i.test(s);
}

/* ---------- pairing ---------- */

function showPairing(msg, ok) {
  $('pairing').classList.remove('hidden');
  $('dashboard').classList.add('hidden');
  $('btn-disconnect').classList.add('hidden');
  var m = $('pair-msg');
  m.textContent = msg || '';
  m.className = 'msg ' + (ok ? 'ok' : 'err');
  setConn('off', 'Not connected');
}

function showDashboard() {
  $('pairing').classList.add('hidden');
  $('dashboard').classList.remove('hidden');
  $('btn-disconnect').classList.remove('hidden');
  setConn('on', 'Connected to ' + baseUrl());
  refreshStatus();
  checkApprovals();
}

function connect() {
  var url = $('in-url').value.trim().replace(/\/+$/, '');
  var tok = $('in-token').value.trim();
  if (!url) { showPairing('Enter the agent base URL.', false); return; }
  localStorage.setItem(LS_URL, url);
  localStorage.setItem(LS_TOKEN, tok);
  var btn = $('btn-connect');
  btn.disabled = true;
  btn.textContent = 'Connecting…';
  health().then(function () {
    btn.disabled = false;
    btn.textContent = 'Connect';
    showDashboard();
  }).catch(function (err) {
    btn.disabled = false;
    btn.textContent = 'Connect';
    showPairing('Could not reach the agent at ' + url + ' (' + err.message + '). Check the address, that ActDesk is running, and the token.', false);
    setConn('err', 'Connection failed');
  });
}

function disconnect() {
  localStorage.removeItem(LS_URL);
  localStorage.removeItem(LS_TOKEN);
  toolCache = null;
  $('in-token').value = '';
  showPairing('Disconnected. Pairing details were removed from this browser.', true);
}

/* ---------- dashboard: status ---------- */

function refreshStatus() {
  var body = $('status-body');
  body.textContent = 'Loading…';
  health().then(function (h) {
    setConn('on', 'Connected to ' + baseUrl());
    body.innerHTML = '';
    var keys = Object.keys(h || {});
    if (!keys.length) { body.textContent = 'Agent answered /health with no fields.'; return; }
    keys.forEach(function (k) {
      var row = document.createElement('div');
      row.className = 'kv-row';
      var a = document.createElement('span'); a.textContent = k;
      var b = document.createElement('b');
      b.textContent = (h[k] !== null && typeof h[k] === 'object') ? JSON.stringify(h[k]) : String(h[k]);
      row.appendChild(a); row.appendChild(b);
      body.appendChild(row);
    });
  }).catch(function (err) {
    setConn('err', 'Agent unreachable');
    body.textContent = 'Could not read /health: ' + err.message;
  });
}

/* ---------- dashboard: screen (gui_foto, in development) ---------- */

function requestScreen() {
  var body = $('screen-body');
  body.innerHTML = '<p class="muted">Asking the agent…</p>';
  listTools().then(function () {
    if (hasTool('gui_foto') === false) throw { missing: true };
    return callTool('gui_foto', {});
  }).then(function (result) {
    var img = null;
    if (result && Array.isArray(result.content)) {
      result.content.forEach(function (c) {
        if (c.type === 'image' && c.data) img = c;
      });
    }
    if (img) {
      body.innerHTML = '';
      var el = document.createElement('img');
      el.alt = 'Screenshot from your ActDesk agent';
      el.src = 'data:' + (img.mimeType || 'image/png') + ';base64,' + img.data;
      body.appendChild(el);
    } else {
      body.innerHTML = '';
      var pre = document.createElement('pre');
      pre.className = 'out';
      pre.textContent = resultText(result);
      body.appendChild(pre);
    }
  }).catch(function (err) {
    if ((err && err.missing) || isMissingTool(err)) {
      body.innerHTML = '<p class="muted">The desktop GUI layer ("eyes and hands") is <strong>in development</strong> and is not part of the current beta, so the agent has no <code>gui_foto</code> tool yet. Screenshots will appear here once that module ships.</p>';
    } else {
      body.innerHTML = '<p class="muted">Screenshot request failed: ' + String(err && err.message || err) + '</p>';
    }
  });
}

/* ---------- dashboard: tools & tasks ---------- */

function out(text) { $('tools-out').textContent = text; }

function doListTools() {
  out('Listing tools…');
  listTools().then(function (tools) {
    if (!tools.length) { out('The agent reported no tools.'); return; }
    out(tools.map(function (t) {
      return '• ' + t.name + (t.description ? ' — ' + t.description : '');
    }).join('\n'));
  }).catch(function (err) { out('tools/list failed: ' + err.message); });
}

function doServerInfo() {
  out('Calling server_info…');
  callTool('server_info', {}).then(function (result) {
    out(resultText(result));
  }).catch(function (err) {
    out(isMissingTool(err)
      ? 'The agent does not expose a server_info tool.'
      : 'server_info failed: ' + err.message);
  });
}

function doCallTool() {
  var name = $('in-tool-name').value.trim();
  if (!name) { out('Enter a tool name first.'); return; }
  var args;
  try { args = JSON.parse($('in-tool-args').value || '{}'); }
  catch (e) { out('Arguments are not valid JSON: ' + e.message); return; }
  out('Calling ' + name + '…');
  callTool(name, args).then(function (result) {
    out(resultText(result));
  }).catch(function (err) {
    out(isMissingTool(err)
      ? 'Tool "' + name + '" is not available on this agent.'
      : 'Call failed: ' + err.message);
  });
}

/* ---------- dashboard: approvals ---------- */

var DEV_NOTE = 'Approvals arrive here when the desktop module is enabled (in development).';

function checkApprovals() {
  var body = $('approvals-body');
  listTools().then(function () {
    if (hasTool('gui_pending_approvals') === false) throw { missing: true };
    return callTool('gui_pending_approvals', {});
  }).then(function (result) {
    var items = null;
    try {
      var parsed = JSON.parse(resultText(result));
      items = Array.isArray(parsed) ? parsed : (parsed.pending || parsed.approvals || null);
    } catch (e) { items = null; }
    if (!items) {
      body.innerHTML = '';
      var pre = document.createElement('pre');
      pre.className = 'out';
      pre.textContent = resultText(result);
      body.appendChild(pre);
      return;
    }
    if (!items.length) {
      body.innerHTML = '<p class="muted">No pending approvals.</p>';
      return;
    }
    body.innerHTML = '';
    items.forEach(function (item, i) {
      var div = document.createElement('div');
      div.className = 'approval';
      var desc = document.createElement('div');
      desc.textContent = (item && (item.description || item.action || item.summary)) || JSON.stringify(item);
      var actions = document.createElement('div');
      actions.className = 'actions';
      var ok = document.createElement('button');
      ok.className = 'btn approve-btn'; ok.type = 'button'; ok.textContent = 'Approve';
      var no = document.createElement('button');
      no.className = 'btn cancel-btn'; no.type = 'button'; no.textContent = 'Cancel';
      var id = item && (item.id || item.permit_id || item.request_id);
      ok.addEventListener('click', function () { decide('gui_approve', id, div); });
      no.addEventListener('click', function () { decide('gui_cancel', id, div); });
      actions.appendChild(ok); actions.appendChild(no);
      div.appendChild(desc); div.appendChild(actions);
      body.appendChild(div);
      void i;
    });
  }).catch(function (err) {
    if ((err && err.missing) || isMissingTool(err)) {
      body.innerHTML = '<p class="muted">' + DEV_NOTE + '</p>';
    } else {
      body.innerHTML = '<p class="muted">Could not check approvals: ' + String(err && err.message || err) + '</p>';
    }
  });
}

function decide(tool, id, div) {
  if (hasTool(tool) === false) {
    div.querySelector('.actions').innerHTML = '<span class="muted">' + DEV_NOTE + '</span>';
    return;
  }
  callTool(tool, id ? { id: id } : {}).then(function () {
    div.innerHTML = '<span class="muted">Done — decision sent to the agent.</span>';
  }).catch(function (err) {
    div.querySelector('.actions').innerHTML = '<span class="muted">' +
      (isMissingTool(err) ? DEV_NOTE : 'Failed: ' + err.message) + '</span>';
  });
}

/* ---------- wiring ---------- */

document.addEventListener('DOMContentLoaded', function () {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js').catch(function () { /* offline shell is a bonus, not a requirement */ });
  }

  // Install hint: show when not already installed as a standalone app.
  var standalone = window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
  if (!standalone && !localStorage.getItem('actdesk.installHintDismissed')) {
    $('install-hint').classList.remove('hidden');
  }
  $('install-dismiss').addEventListener('click', function () {
    localStorage.setItem('actdesk.installHintDismissed', '1');
    $('install-hint').classList.add('hidden');
  });

  $('in-url').value = baseUrl();
  $('btn-connect').addEventListener('click', connect);
  $('btn-disconnect').addEventListener('click', disconnect);
  $('btn-refresh-status').addEventListener('click', refreshStatus);
  $('btn-screen').addEventListener('click', requestScreen);
  $('btn-tools').addEventListener('click', doListTools);
  $('btn-serverinfo').addEventListener('click', doServerInfo);
  $('btn-call').addEventListener('click', doCallTool);
  $('btn-approvals').addEventListener('click', checkApprovals);

  if (paired()) {
    health().then(showDashboard).catch(function () {
      showPairing('Saved agent did not answer. Check the address/token and connect again.', false);
    });
  }
});
