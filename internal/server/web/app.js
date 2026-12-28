(function () {
  'use strict';

  const csrfMeta = document.querySelector('meta[name="devpad-token"]');
  const CSRF_TOKEN = csrfMeta ? (csrfMeta.getAttribute('content') || '') : '';
  const IS_MAC = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || '');

  const SAMPLE_JWT =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
    'eyJzdWIiOiJ1c3JfMDFKREVWUEFEMDAwMSIsIm5hbWUiOiJBbGV4IFJpdmVyYSIsInJvbGUiOiJtYWludGFpbmVyIiwiaXNzIjoiZGV2cGFkLmxvY2FsIiwiYXVkIjoid29ya2JlbmNoIiwiaWF0IjoxNzk3MTgzMzg5LCJleHAiOjE4Mjg3MTkzODl9.' +
    '1xRebJGEKpVpUow0GGiTXLpUBrKxFJZFWcUeieuCrfg';
  const SAMPLE_JWT_SECRET = 'devpad-sample-secret';

  const SAMPLE_CERT = [
    '-----BEGIN CERTIFICATE-----',
    'MIIDpjCCAo6gAwIBAgIUZ5Av8Ip9YO+nFIqEjEFh/DjEvmAwDQYJKoZIhvcNAQEL',
    'BQAwRTEfMB0GA1UEAwwWd29ya2JlbmNoLmRldnBhZC5sb2NhbDEVMBMGA1UECgwM',
    'RGV2cGFkIExvY2FsMQswCQYDVQQGEwJVUzAeFw0yNjEyMTMxNzM2MjlaFw0zNjEy',
    'MTAxNzM2MjlaMEUxHzAdBgNVBAMMFndvcmtiZW5jaC5kZXZwYWQubG9jYWwxFTAT',
    'BgNVBAoMDERldnBhZCBMb2NhbDELMAkGA1UEBhMCVVMwggEiMA0GCSqGSIb3DQEB',
    'AQUAA4IBDwAwggEKAoIBAQCPCxEz2JwbaC4YvFj50a0leiDKhAX1qjOEGZAbCta/',
    'tHSWa7JVi9p67mD1k5LVZn0acxaLOs57gHIV9S4G7fffLgFfYodULmIX9HnKo2DK',
    'LU8ZCRjhwu6Nn/8VEjny9cf3rr8UI3uCl7yQJWuhdui0K7yjgGJW6SS2VLjSXBI5',
    'B1OFvrfkeJJBJz7Xgay0gAqyovvlPzUu9fijHBBp3/2PnoAgDvceTKY2Qx9aXdcO',
    'KKreS0sc0iJlF5TZgiDMqqAmicRX2KKLaVOFS30AqMwT91/ZyDonIKlgMVwOqBQ3',
    'Z3pjzU/04nYi5MzmLlOubJq/BSH/0jFwewAPxpbbAj8FAgMBAAGjgY0wgYowHQYD',
    'VR0OBBYEFEWRRTkPGd3yWsi3rfiNjYfuhmY8MB8GA1UdIwQYMBaAFEWRRTkPGd3y',
    'Wsi3rfiNjYfuhmY8MA8GA1UdEwEB/wQFMAMBAf8wNwYDVR0RBDAwLoIWd29ya2Jl',
    'bmNoLmRldnBhZC5sb2NhbIIOKi5kZXZwYWQubG9jYWyHBH8AAAEwDQYJKoZIhvcN',
    'AQELBQADggEBAHRqaEQJj/o9ZawJAeRYUeCbx9lQSlm2AvKWh9MiP52Ewiq825K1',
    'MD5JaWhZ8vEfiLYgZ3ndkpIn+kiXtr/+v1BzD4LMrRFh/fjkl86AOvt2ubojImz+',
    'Ubsqjq6NpJBl1uustPB6siBHpGMGmJcSvp6FvElqXAy/1eLLWKBuNF0SYEE3CVak',
    'X2d+1zGmR0NL6BjIMZ+K/g5peI60Cax+z66787+BtwhjsP37g2MmiW7q6P+ihZC0',
    'eLmxNnzhTefH/APTnxReh1Dw3f2BHp2/FXMcY9tQoRw3HXSiIS+qu1hG9JhtVfoX',
    'nAOJmjm8GAxGyuixMZ8nsLjL7Rn2sPq8IsY=',
    '-----END CERTIFICATE-----'
  ].join('\n');

  const SAMPLE_JSON = JSON.stringify(
    {
      service: 'devpad-api',
      version: '1.4.0',
      listen: '127.0.0.1:4318',
      features: { offline: true, zero_egress: true },
      users: [
        { id: 'usr_01', email: 'alex@devpad.local', role: 'admin' },
        { id: 'usr_02', email: 'sam@devpad.local', role: 'viewer' }
      ]
    },
    null,
    2
  );

  const SAMPLE_MCP = [
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"claude-code","version":"1.0"}}}',
    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"decode_jwt","arguments":{"token":"eyJhbGciOiJIUzI1NiJ9.e30.sig"}}}',
    '{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"JWT decoded offline"}]}}'
  ].join('\n');

  const SAMPLE_SSE = [
    'event: message_start',
    'data: {"type":"message_start","message":{"model":"claude-sonnet-4.5","usage":{"input_tokens":142}}}',
    '',
    'event: content_block_delta',
    'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"All 19 tools run "}}',
    '',
    'event: content_block_delta',
    'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"100% offline in zero-egress Go/WASM."}}',
    '',
    'event: message_delta',
    'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":18}}',
    '',
    'event: message_stop',
    'data: {"type":"message_stop"}'
  ].join('\n');

  const SAMPLE_TOKENS =
    'System: You are an offline security & protocol auditor.\n' +
    'Inspect this MCP JSON-RPC 2.0 tool call and verify zero network egress across 127.0.0.1 and browser WebAssembly.';

  const SAMPLE_SECRETS = [
    'ANTHROPIC_API_KEY=sk-ant-api03-examplekey1234567890abcdef',
    'OPENAI_API_KEY=sk-proj-example9876543210zyxwvutsrq',
    'GITHUB_TOKEN=ghp_example1234567890abcdef1234567890abcd',
    'DATABASE_URL=postgres://admin:SuperSecret99!@db.internal:5432/prod',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfMDEifQ.sig12345',
    'Contact: alex@acme.dev from 10.24.5.17 (127.0.0.1 preserved)'
  ].join('\n');

  const SAMPLE_STRUCT = JSON.stringify(
    {
      session_id: 'ses_01jf',
      agent: 'claude-code',
      cache_hit_pct: 94.2,
      waste_alert: false,
      events: [
        { turn: 1, tool: 'Read', dup_reads: 0 },
        { turn: 2, tool: 'Edit', note: 'applied patch' }
      ]
    },
    null,
    2
  );

  const INSPECT_SAMPLES = {
    mcp: SAMPLE_MCP,
    sse: SAMPLE_SSE,
    secrets: SAMPLE_SECRETS,
    jwt: SAMPLE_JWT,
    cert: SAMPLE_CERT,
    cron: '*/15 9-17 * * 1-5',
    time: '1735689600',
    cidr: '10.24.0.0/20',
    ulid: '01JFE8Z4K1M9R7B2C3D4E5F6G7',
    json: '{"service":"devpad","offline":true,"ports":[4318,8443]}',
    url: 'https://api.devpad.local:8443/v2/inspect?mode=strict&tag=v1#result',
    base64: 'ZGV2cGFkOiBvZmZsaW5lIGJ5IGRlc2lnbg=='
  };

  const state = {
    activeTool: 'inspect',
    debounceTimers: Object.create(null),
    requestSeq: Object.create(null),
    lastCopyText: Object.create(null),
    jsonMode: 'format',
    diffMode: 'auto',
    convertTo: 'yaml',
    codecKind: 'base64',
    codecOp: 'encode',
    idOp: 'generate',
    idKind: 'uuidv7',
    textOp: 'snake',
    refKind: 'chmod',
    redactStyle: 'placeholder',
    keygenKind: 'ed25519',
    structTarget: 'go',
    paletteOpen: false,
    paletteMatches: [],
    paletteIndex: 0
  };

  /* ---------- DOM Utilities ---------- */

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'className') {
          node.className = v;
        } else if (k === 'textContent') {
          node.textContent = v;
        } else if (k === 'dataset' && typeof v === 'object') {
          for (const [dk, dv] of Object.entries(v)) {
            node.dataset[dk] = dv;
          }
        } else if (k.startsWith('on') && typeof v === 'function') {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else if (v === true) {
          node.setAttribute(k, '');
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    for (const child of children) {
      if (child === undefined || child === null || child === false) continue;
      if (Array.isArray(child)) {
        for (const c of child) {
          if (c !== undefined && c !== null && c !== false) {
            node.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
          }
        }
      } else {
        node.appendChild(
          typeof child === 'string' || typeof child === 'number' ? document.createTextNode(String(child)) : child
        );
      }
    }
    return node;
  }

  function clearNode(node) {
    if (node) node.replaceChildren();
  }

  function emptyState(text) {
    return el('div', { className: 'empty-state', textContent: text });
  }

  function badge(text, variant) {
    const cls = variant ? `badge badge-${variant}` : 'badge';
    return el('span', { className: cls, textContent: String(text) });
  }

  function formatValue(val) {
    if (val === undefined || val === null) return '';
    if (typeof val === 'object') return JSON.stringify(val, null, 2);
    return String(val);
  }

  async function copyText(text, triggerBtn) {
    const str = text == null ? '' : String(text);
    if (!str) return;
    let ok = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(str);
        ok = true;
      }
    } catch (_) {
      ok = false;
    }
    if (!ok) {
      const ta = document.createElement('textarea');
      ta.value = str;
      ta.setAttribute('readonly', '');
      ta.className = 'sr-copy-helper';
      document.body.appendChild(ta);
      ta.select();
      try {
        ok = document.execCommand('copy');
      } catch (_) {
        ok = false;
      }
      document.body.removeChild(ta);
    }
    if (triggerBtn && ok) {
      const prev = triggerBtn.textContent;
      triggerBtn.textContent = 'Copied';
      window.setTimeout(() => {
        if (triggerBtn.textContent === 'Copied') {
          triggerBtn.textContent = prev;
        }
      }, 1300);
    }
  }

  function makeCopyMiniBtn(value, label) {
    return el('button', {
      type: 'button',
      className: 'copy-mini-btn',
      textContent: label || 'Copy',
      onClick: (e) => {
        e.stopPropagation();
        copyText(value, e.currentTarget);
      }
    });
  }

  function renderKVGrid(items) {
    const grid = el('div', { className: 'kv-grid' });
    for (const item of items) {
      if (item.value === undefined || item.value === null || item.value === '') continue;
      const valStr = formatValue(item.value);
      const top = el(
        'div',
        { className: 'kv-card-top' },
        el('span', { className: 'kv-key', textContent: item.key }),
        item.copyable !== false ? makeCopyMiniBtn(valStr) : null
      );
      const valEl = el('div', { className: 'kv-val', textContent: valStr });
      grid.appendChild(el('div', { className: 'kv-card' }, top, valEl));
    }
    return grid;
  }

  function renderCodeCard(title, content, badges) {
    const text = typeof content === 'string' ? content : JSON.stringify(content, null, 2);
    const headerRight = el('div', { className: 'badge-row' });
    if (Array.isArray(badges)) {
      for (const b of badges) headerRight.appendChild(b);
    }
    headerRight.appendChild(makeCopyMiniBtn(text));
    return el(
      'div',
      { className: 'card' },
      el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: title }), headerRight),
      el('div', { className: 'card-body card-body-flush' }, el('pre', { className: 'code-box', textContent: text }))
    );
  }

  /* ---------- API Client ---------- */

  function showError(msg) {
    const errBox = $('tool-error');
    if (!msg) {
      errBox.hidden = true;
      errBox.textContent = '';
      return;
    }
    errBox.textContent = msg;
    errBox.hidden = false;
  }

  function isWasmRuntime() {
    return (
      document.documentElement.dataset.runtime === 'wasm' ||
      typeof window.__DEVPAD_WASM_CALL__ === 'function'
    );
  }

  let wasmReadyPromise = null;

  function waitForWasmReady() {
    if (window.__DEVPAD_WASM_READY__ && typeof window.__DEVPAD_WASM_CALL__ === 'function') {
      return Promise.resolve();
    }
    if (window.__DEVPAD_WASM_ERROR__) {
      return Promise.reject(new Error(String(window.__DEVPAD_WASM_ERROR__)));
    }
    if (!wasmReadyPromise) {
      wasmReadyPromise = new Promise((resolve, reject) => {
        const cleanup = () => {
          window.removeEventListener('devpad:wasm-ready', onReady);
          window.removeEventListener('devpad:wasm-error', onError);
        };
        const onReady = () => {
          cleanup();
          resolve();
        };
        const onError = (e) => {
          cleanup();
          const detail = e && e.detail ? String(e.detail) : 'Failed to initialize Go WASM engine.';
          reject(new Error(detail));
        };
        window.addEventListener('devpad:wasm-ready', onReady, { once: true });
        window.addEventListener('devpad:wasm-error', onError, { once: true });
        if (window.__DEVPAD_WASM_READY__ && typeof window.__DEVPAD_WASM_CALL__ === 'function') {
          cleanup();
          resolve();
        } else if (window.__DEVPAD_WASM_ERROR__) {
          cleanup();
          reject(new Error(String(window.__DEVPAD_WASM_ERROR__)));
        }
      });
    }
    return wasmReadyPromise;
  }

  function parseResponseBody(raw) {
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch (_) {
      return { error: raw };
    }
  }

  async function wasmPost(endpoint, payload) {
    await waitForWasmReady();
    if (typeof window.__DEVPAD_WASM_CALL__ !== 'function') {
      throw new Error('Go WASM bridge is unavailable.');
    }
    const result = window.__DEVPAD_WASM_CALL__(endpoint, JSON.stringify(payload));
    const status = result && typeof result.status === 'number' ? result.status : 500;
    const raw = result && typeof result.body === 'string' ? result.body : '';
    const data = parseResponseBody(raw);
    if (status >= 400) {
      const msg = (data && (data.error || data.message)) || `Request failed (HTTP ${status})`;
      throw new Error(msg);
    }
    return data;
  }

  async function fetchPost(endpoint, payload) {
    let res;
    try {
      res = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Devpad-Token': CSRF_TOKEN
        },
        body: JSON.stringify(payload)
      });
    } catch (_) {
      throw new Error('Unable to reach local devpad server (127.0.0.1). Ensure devpad is running.');
    }

    const raw = await res.text();
    const data = parseResponseBody(raw);
    if (!res.ok) {
      const msg = (data && (data.error || data.message)) || `Request failed (HTTP ${res.status})`;
      throw new Error(msg);
    }
    return data;
  }

  async function apiPost(toolId, endpoint, payload) {
    const seq = (state.requestSeq[toolId] || 0) + 1;
    state.requestSeq[toolId] = seq;

    let data;
    try {
      data = isWasmRuntime() ? await wasmPost(endpoint, payload) : await fetchPost(endpoint, payload);
    } catch (err) {
      if (state.requestSeq[toolId] === seq && state.activeTool === toolId) {
        showError((err && err.message) || 'Request failed.');
      }
      return null;
    }

    if (state.requestSeq[toolId] !== seq) {
      return null;
    }

    if (state.activeTool === toolId) {
      showError('');
    }
    recordHistory(toolId);
    return data;
  }

  function setSecurityPill(text, title) {
    const pill = document.querySelector('.security-pill');
    if (!pill) return;
    if (title) {
      pill.setAttribute('title', title);
    }
    const label = pill.querySelector('span:not(.status-dot)');
    if (label) {
      label.textContent = text;
    }
  }

  function initWasmRuntimeUI() {
    if (!isWasmRuntime()) return;

    const repoLink = $('repoLink');
    if (repoLink) {
      repoLink.hidden = false;
      repoLink.style.textDecoration = 'none';
    }

    const readyText = 'Offline · Browser WASM · Zero Egress';
    const readyTitle = 'Running Go engine locally in browser WebAssembly with zero network egress';

    if (window.__DEVPAD_WASM_READY__ && typeof window.__DEVPAD_WASM_CALL__ === 'function') {
      setSecurityPill(readyText, readyTitle);
      return;
    }

    waitForWasmReady()
      .then(() => {
        setSecurityPill(readyText, readyTitle);
      })
      .catch(() => {
        // wasm-loader.js already surfaces failure state on the pill and error banner
      });
  }

  /* ---------- Tool Implementations ---------- */

  const INSPECT_ROUTE_MAP = {
    mcp: { tool: 'mcp', label: 'MCP & Tool-Call Inspector', apply: (v) => { $('mcp-input').value = v; } },
    sse: { tool: 'sse', label: 'SSE Stream Decoder', apply: (v) => { $('sse-input').value = v; } },
    secrets: { tool: 'redact', label: 'Secret & PII Redactor', apply: (v) => { $('redact-input').value = v; } },
    jwt: { tool: 'jwt', label: 'JWT Debugger', apply: (v) => { $('jwt-token').value = v; } },
    x509: { tool: 'cert', label: 'X.509 Cert Inspector', apply: (v) => { $('cert-pem').value = v; } },
    cert: { tool: 'cert', label: 'X.509 Cert Inspector', apply: (v) => { $('cert-pem').value = v; } },
    pem: { tool: 'cert', label: 'X.509 Cert Inspector', apply: (v) => { $('cert-pem').value = v; } },
    cron: { tool: 'cron', label: 'Cron Explainer', apply: (v) => { $('cron-expr').value = v; } },
    timestamp: { tool: 'time', label: 'Timestamp & TZ', apply: (v) => { $('time-input').value = v; } },
    time: { tool: 'time', label: 'Timestamp & TZ', apply: (v) => { $('time-input').value = v; } },
    cidr: { tool: 'cidr', label: 'CIDR & Subnet', apply: (v) => { $('cidr-input').value = v; } },
    uuid: { tool: 'id', label: 'UUID & ULID', apply: (v) => { setIdOp('inspect'); $('id-input').value = v; } },
    ulid: { tool: 'id', label: 'UUID & ULID', apply: (v) => { setIdOp('inspect'); $('id-input').value = v; } },
    json: { tool: 'json', label: 'JSON Format & Query', apply: (v) => { $('json-input').value = v; } },
    url: { tool: 'url', label: 'URL Parser', apply: (v) => { $('url-input').value = v; } },
    base64: { tool: 'codec', label: 'Base64 / Hex / URL / HTML', apply: (v) => { setCodecKind('base64'); setCodecOp('decode'); $('codec-input').value = v; } },
    hex: { tool: 'codec', label: 'Base64 / Hex / URL / HTML', apply: (v) => { setCodecKind('hex'); setCodecOp('decode'); $('codec-input').value = v; } }
  };

  function resolveInspectRoute(kind) {
    if (!kind) return null;
    const k = String(kind).toLowerCase();
    for (const [key, target] of Object.entries(INSPECT_ROUTE_MAP)) {
      if (k === key || k.includes(key)) return target;
    }
    return null;
  }

  function renderInspectOutput(data, rawInput) {
    const container = $('inspect-output');
    clearNode(container);

    const kind = data.kind || 'unknown';
    const route = resolveInspectRoute(kind);

    const left = el('div', { className: 'summary-main' });
    left.appendChild(badge(kind.toUpperCase(), kind === 'unknown' ? 'warning' : 'accent'));
    if (data.confidence !== undefined && data.confidence !== null && data.confidence !== '') {
      const confStr = typeof data.confidence === 'number'
        ? `${Math.round(data.confidence <= 1 ? data.confidence * 100 : data.confidence)}% confidence`
        : String(data.confidence);
      left.appendChild(badge(confStr, 'success'));
    }
    if (data.summary) {
      left.appendChild(el('span', { className: 'summary-text', textContent: data.summary }));
    }

    const banner = el('div', { className: 'summary-banner' }, left);
    if (route) {
      banner.appendChild(
        el('button', {
          type: 'button',
          className: 'btn btn-primary btn-sm',
          textContent: `Open in ${route.label} →`,
          onClick: () => {
            route.apply(rawInput);
            switchTool(route.tool, true);
          }
        })
      );
    }
    container.appendChild(banner);

    if (data.result !== undefined && data.result !== null) {
      if (typeof data.result === 'object' && !Array.isArray(data.result)) {
        const scalars = [];
        for (const [k, v] of Object.entries(data.result)) {
          if (v === null || v === undefined) continue;
          if (typeof v !== 'object') {
            scalars.push({ key: k, value: v });
          }
        }
        if (scalars.length > 0) {
          container.appendChild(renderKVGrid(scalars));
        }
        container.appendChild(renderCodeCard('Decoded Result', data.result));
        state.lastCopyText.inspect = JSON.stringify(data.result, null, 2);
      } else {
        container.appendChild(renderCodeCard('Decoded Result', data.result));
        state.lastCopyText.inspect = formatValue(data.result);
      }
    } else {
      state.lastCopyText.inspect = JSON.stringify(data, null, 2);
    }
  }

  function renderJwtOutput(data) {
    const container = $('jwt-output');
    clearNode(container);

    const statusBar = el('div', { className: 'summary-banner' });
    const badges = el('div', { className: 'badge-row' });

    if (data.algorithm) {
      badges.appendChild(badge(`alg: ${data.algorithm}`, 'accent'));
    }

    if (data.expired === true) {
      badges.appendChild(badge(`Expired${data.expires_in ? ` (${data.expires_in})` : ''}`, 'danger'));
    } else if (data.expired === false && data.expires_at) {
      badges.appendChild(badge(`Valid${data.expires_in ? ` (${data.expires_in})` : ''}`, 'success'));
    } else {
      badges.appendChild(badge('No exp claim', 'neutral'));
    }

    if (data.verified === true) {
      badges.appendChild(badge('Signature Verified', 'success'));
    } else if (data.verified === false && ($('jwt-secret').value.trim() || $('jwt-pubkey').value.trim())) {
      badges.appendChild(badge('Invalid Signature', 'danger'));
    } else {
      badges.appendChild(badge('Signature Unverified', 'warning'));
    }

    statusBar.appendChild(badges);
    if (data.verify_detail) {
      statusBar.appendChild(el('span', { className: 'muted mono', textContent: data.verify_detail }));
    }
    container.appendChild(statusBar);

    const timeItems = [
      { key: 'Issued At (iat)', value: data.issued_at },
      { key: 'Not Before (nbf)', value: data.not_before },
      { key: 'Expires At (exp)', value: data.expires_at },
      { key: 'Expires In', value: data.expires_in }
    ].filter((x) => x.value);

    if (timeItems.length > 0) {
      container.appendChild(renderKVGrid(timeItems));
    }

    const split = el('div', { className: 'split-2' });
    split.appendChild(renderCodeCard('Header', data.header || {}));
    split.appendChild(renderCodeCard('Payload', data.payload || {}));
    container.appendChild(split);

    if (data.signature) {
      container.appendChild(renderKVGrid([{ key: 'Signature (Base64URL)', value: data.signature }]));
    }

    state.lastCopyText.jwt = JSON.stringify({ header: data.header, payload: data.payload }, null, 2);
  }

  function renderCertOutput(data) {
    const container = $('cert-output');
    clearNode(container);

    const certs = Array.isArray(data.certificates) ? data.certificates : [];
    if (certs.length === 0) {
      container.appendChild(emptyState('No X.509 certificates found in PEM input.'));
      state.lastCopyText.cert = '';
      return;
    }

    certs.forEach((cert, idx) => {
      const card = el('div', { className: 'card' });
      const title = `Certificate #${idx + 1}${cert.subject ? ` — ${cert.subject}` : ''}`;
      const badges = el('div', { className: 'badge-row' });

      if (cert.expired) {
        badges.appendChild(badge('Expired', 'danger'));
      } else {
        const days = typeof cert.days_remaining === 'number' ? cert.days_remaining : null;
        const variant = days !== null && days < 30 ? 'warning' : 'success';
        badges.appendChild(badge(days !== null ? `Valid (${days}d left)` : 'Valid', variant));
      }
      badges.appendChild(badge(cert.is_ca ? 'CA' : 'Leaf', cert.is_ca ? 'accent' : 'neutral'));

      card.appendChild(
        el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: title }), badges)
      );

      const body = el('div', { className: 'card-body' });
      body.appendChild(
        renderKVGrid([
          { key: 'Subject', value: cert.subject },
          { key: 'Issuer', value: cert.issuer },
          { key: 'Serial Number', value: cert.serial },
          { key: 'Not Before', value: cert.not_before },
          { key: 'Not After', value: cert.not_after },
          {
            key: 'Public Key',
            value: [cert.key_algorithm, cert.key_bits ? `${cert.key_bits}-bit` : ''].filter(Boolean).join(' ')
          },
          { key: 'Signature Alg', value: cert.signature_algorithm },
          { key: 'SHA-256 Fingerprint', value: cert.sha256_fingerprint },
          { key: 'SHA-1 Fingerprint', value: cert.sha1_fingerprint }
        ])
      );

      const dns = Array.isArray(cert.dns_names) ? cert.dns_names : [];
      const ips = Array.isArray(cert.ip_addresses) ? cert.ip_addresses : [];
      const usages = Array.isArray(cert.key_usage) ? cert.key_usage : [];

      if (dns.length || ips.length || usages.length) {
        const extra = el('div', { className: 'output-panel' });
        if (dns.length || ips.length) {
          const chips = el('div', { className: 'chip-list' });
          for (const d of dns) chips.appendChild(el('span', { className: 'chip-tag', textContent: `DNS:${d}` }));
          for (const ip of ips) chips.appendChild(el('span', { className: 'chip-tag', textContent: `IP:${ip}` }));
          extra.appendChild(
            el('div', { className: 'field' }, el('span', { className: 'field-label', textContent: 'Subject Alternative Names' }), chips)
          );
        }
        if (usages.length) {
          const uChips = el('div', { className: 'chip-list' });
          for (const u of usages) uChips.appendChild(el('span', { className: 'chip-tag', textContent: u }));
          extra.appendChild(
            el('div', { className: 'field' }, el('span', { className: 'field-label', textContent: 'Key Usage' }), uChips)
          );
        }
        body.appendChild(el('div', { className: 'toolbar' }, extra));
      }

      card.appendChild(body);
      container.appendChild(card);
    });

    state.lastCopyText.cert = JSON.stringify(certs, null, 2);
  }

  function renderHashOutput(data) {
    const container = $('hash-output');
    clearNode(container);

    const top = el('div', { className: 'summary-banner' });
    const badges = el('div', { className: 'badge-row' });
    if (typeof data.input_bytes === 'number') {
      badges.appendChild(badge(`${data.input_bytes} bytes`, 'neutral'));
    }
    if ($('hash-compare').value.trim()) {
      badges.appendChild(
        data.compare_match ? badge('Compare: Match', 'success') : badge('Compare: No Match', 'danger')
      );
    }
    top.appendChild(badges);
    container.appendChild(top);

    const rows = [
      { alg: 'MD5', val: data.md5 },
      { alg: 'SHA-1', val: data.sha1 },
      { alg: 'SHA-256', val: data.sha256 },
      { alg: 'SHA-512', val: data.sha512 },
      { alg: 'HMAC-SHA256', val: data.hmac_sha256 },
      { alg: 'HMAC-SHA512', val: data.hmac_sha512 }
    ].filter((r) => r.val);

    const table = el('table', { className: 'data-table' });
    table.appendChild(
      el(
        'thead',
        null,
        el('tr', null, el('th', null, 'Algorithm'), el('th', null, 'Hex Digest'), el('th', null, ''))
      )
    );
    const tbody = el('tbody');
    for (const r of rows) {
      tbody.appendChild(
        el(
          'tr',
          null,
          el('td', { className: 'mono-cell', textContent: r.alg }),
          el('td', { className: 'mono-cell', textContent: r.val }),
          el('td', null, makeCopyMiniBtn(r.val))
        )
      );
    }
    table.appendChild(tbody);

    container.appendChild(
      el('div', { className: 'card' }, el('div', { className: 'table-wrap' }, table))
    );

    state.lastCopyText.hash = rows.map((r) => `${r.alg}: ${r.val}`).join('\n');
  }

  function renderDiffOutput(data) {
    const container = $('diff-output');
    const statsBox = $('diff-stats');
    clearNode(container);
    clearNode(statsBox);

    if (data.mode_used) {
      statsBox.appendChild(badge(`mode: ${data.mode_used}`, 'accent'));
    }
    statsBox.appendChild(data.equal ? badge('Identical', 'success') : badge('Differences Found', 'warning'));
    if (data.stats) {
      statsBox.appendChild(badge(`+${data.stats.added || 0}`, 'success'));
      statsBox.appendChild(badge(`-${data.stats.removed || 0}`, 'danger'));
      statsBox.appendChild(badge(`~${data.stats.changed || 0}`, 'warning'));
    }

    const changes = Array.isArray(data.changes) ? data.changes : [];
    if (changes.length > 0) {
      const table = el('table', { className: 'data-table' });
      table.appendChild(
        el(
          'thead',
          null,
          el('tr', null, el('th', null, 'Op'), el('th', null, 'Path'), el('th', null, 'Before'), el('th', null, 'After'))
        )
      );
      const tbody = el('tbody');
      for (const ch of changes) {
        const op = (ch.op || 'change').toLowerCase();
        const opVariant = op === 'add' || op === 'added' ? 'success' : op === 'remove' || op === 'removed' ? 'danger' : 'warning';
        tbody.appendChild(
          el(
            'tr',
            null,
            el('td', null, badge(ch.op || 'changed', opVariant)),
            el('td', { className: 'mono-cell', textContent: ch.path || '(root)' }),
            el('td', { className: 'mono-cell', textContent: formatValue(ch.before) }),
            el('td', { className: 'mono-cell', textContent: formatValue(ch.after) })
          )
        );
      }
      table.appendChild(tbody);
      container.appendChild(
        el(
          'div',
          { className: 'card' },
          el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: `Structured Changes (${changes.length})` })),
          el('div', { className: 'table-wrap' }, table)
        )
      );
    }

    if (data.unified) {
      const pre = el('pre', { className: 'diff-unified' });
      const lines = String(data.unified).split('\n');
      for (const line of lines) {
        let cls = 'diff-line';
        if (line.startsWith('+') && !line.startsWith('+++')) cls += ' diff-line-add';
        else if (line.startsWith('-') && !line.startsWith('---')) cls += ' diff-line-del';
        else if (line.startsWith('@@') || line.startsWith('---') || line.startsWith('+++')) cls += ' diff-line-hunk';
        pre.appendChild(el('span', { className: cls, textContent: line || ' ' }));
      }
      container.appendChild(
        el(
          'div',
          { className: 'card' },
          el(
            'div',
            { className: 'card-header' },
            el('span', { className: 'card-title', textContent: 'Unified Diff' }),
            makeCopyMiniBtn(data.unified)
          ),
          pre
        )
      );
    } else if (data.equal && changes.length === 0) {
      container.appendChild(emptyState('Left and right inputs are identical.'));
    }

    state.lastCopyText.diff = data.unified || JSON.stringify(changes, null, 2);
  }

  function renderCronOutput(data) {
    const container = $('cron-output');
    clearNode(container);

    const hero = el('div', { className: 'summary-banner' });
    hero.appendChild(el('span', { className: 'summary-text', textContent: data.description || 'Schedule parsed' }));
    const meta = el('div', { className: 'badge-row' });
    if (data.normalized) meta.appendChild(badge(data.normalized, 'accent'));
    hero.appendChild(meta);
    container.appendChild(hero);

    const runs = Array.isArray(data.next_runs) ? data.next_runs : [];
    if (runs.length > 0) {
      const table = el('table', { className: 'data-table' });
      table.appendChild(
        el(
          'thead',
          null,
          el('tr', null, el('th', null, '#'), el('th', null, 'Local'), el('th', null, 'UTC'), el('th', null, 'Relative'))
        )
      );
      const tbody = el('tbody');
      runs.forEach((run, i) => {
        tbody.appendChild(
          el(
            'tr',
            null,
            el('td', { className: 'mono-cell muted', textContent: String(i + 1) }),
            el('td', { className: 'mono-cell', textContent: run.local || '' }),
            el('td', { className: 'mono-cell', textContent: run.utc || '' }),
            el('td', { className: 'muted', textContent: run.relative || '' })
          )
        );
      });
      table.appendChild(tbody);
      container.appendChild(
        el(
          'div',
          { className: 'card' },
          el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: `Next ${runs.length} Scheduled Runs` })),
          el('div', { className: 'table-wrap' }, table)
        )
      );
    }

    state.lastCopyText.cron = [
      data.description || '',
      ...runs.map((r, i) => `${i + 1}. ${r.local || r.utc} (${r.relative || ''})`)
    ]
      .filter(Boolean)
      .join('\n');
  }

  function renderTimeOutput(data) {
    const container = $('time-output');
    clearNode(container);

    const top = el('div', { className: 'summary-banner' });
    const badges = el('div', { className: 'badge-row' });
    if (data.detected_unit) badges.appendChild(badge(`detected: ${data.detected_unit}`, 'accent'));
    if (data.relative) badges.appendChild(badge(data.relative, 'success'));
    top.appendChild(badges);
    container.appendChild(top);

    const items = [
      { key: 'Local', value: data.local },
      { key: 'UTC (ISO 8601)', value: data.utc },
      { key: 'RFC 1123', value: data.rfc1123 },
      { key: 'Unix (seconds)', value: data.unix },
      { key: 'Unix (milliseconds)', value: data.unix_ms },
      { key: 'Unix (microseconds)', value: data.unix_us },
      { key: 'Unix (nanoseconds)', value: data.unix_ns }
    ];
    container.appendChild(renderKVGrid(items));

    state.lastCopyText.time = items
      .filter((i) => i.value !== undefined && i.value !== null && i.value !== '')
      .map((i) => `${i.key}: ${i.value}`)
      .join('\n');
  }

  function renderRegexOutput(data, rawInput) {
    const container = $('regex-output');
    clearNode(container);

    const top = el('div', { className: 'summary-banner' });
    const badges = el('div', { className: 'badge-row' });
    badges.appendChild(data.valid ? badge('Valid Pattern', 'success') : badge('Invalid Pattern', 'danger'));
    badges.appendChild(badge(`${data.match_count || 0} match${data.match_count === 1 ? '' : 'es'}`, data.match_count > 0 ? 'accent' : 'neutral'));
    top.appendChild(badges);
    container.appendChild(top);

    const matches = Array.isArray(data.matches) ? data.matches : [];
    const preview = el('div', { className: 'regex-preview' });

    if (matches.length === 0 || !rawInput) {
      preview.textContent = rawInput || '';
    } else {
      const encoder = new TextEncoder();
      const decoder = new TextDecoder('utf-8', { fatal: false });
      const bytes = encoder.encode(rawInput);
      const sorted = [...matches].sort((a, b) => a.start - b.start);
      let cursor = 0;

      for (const m of sorted) {
        const start = Math.max(0, Math.min(bytes.length, Number(m.start) || 0));
        const end = Math.max(start, Math.min(bytes.length, Number(m.end) || 0));
        if (start < cursor) continue;
        if (start > cursor) {
          preview.appendChild(document.createTextNode(decoder.decode(bytes.slice(cursor, start))));
        }
        const matchedText = decoder.decode(bytes.slice(start, end));
        preview.appendChild(el('mark', { className: 'regex-match', textContent: matchedText || '∅' }));
        cursor = end;
      }
      if (cursor < bytes.length) {
        preview.appendChild(document.createTextNode(decoder.decode(bytes.slice(cursor))));
      }
    }

    container.appendChild(
      el(
        'div',
        { className: 'card' },
        el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: 'Highlighted Matches' })),
        preview
      )
    );

    if (matches.length > 0) {
      const table = el('table', { className: 'data-table' });
      table.appendChild(
        el(
          'thead',
          null,
          el('tr', null, el('th', null, '#'), el('th', null, 'Full Match'), el('th', null, 'Bytes'), el('th', null, 'Capture Groups'))
        )
      );
      const tbody = el('tbody');
      matches.forEach((m, idx) => {
        const groups = Array.isArray(m.groups) ? m.groups : [];
        const gCell = el('td', { className: 'mono-cell' });
        if (groups.length === 0) {
          gCell.appendChild(el('span', { className: 'muted', textContent: '—' }));
        } else {
          const list = el('div', { className: 'chip-list' });
          for (const g of groups) {
            const label = g.name ? `${g.name}: ${g.value}` : `$${g.index}: ${g.value}`;
            list.appendChild(el('span', { className: 'chip-tag', textContent: label }));
          }
          gCell.appendChild(list);
        }
        tbody.appendChild(
          el(
            'tr',
            null,
            el('td', { className: 'mono-cell muted', textContent: String(idx + 1) }),
            el('td', { className: 'mono-cell', textContent: m.full }),
            el('td', { className: 'mono-cell muted', textContent: `${m.start}..${m.end}` }),
            gCell
          )
        );
      });
      table.appendChild(tbody);
      container.appendChild(
        el(
          'div',
          { className: 'card' },
          el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: 'Capture Groups' })),
          el('div', { className: 'table-wrap' }, table)
        )
      );
    }

    if ($('regex-replace-mode').checked || (data.replaced !== undefined && data.replaced !== '' && $('regex-replace').value !== '')) {
      container.appendChild(renderCodeCard('Replaced Output', data.replaced || ''));
      state.lastCopyText.regex = data.replaced || '';
    } else {
      state.lastCopyText.regex = matches.map((m) => m.full).join('\n');
    }
  }

  function renderUrlOutput(data) {
    const container = $('url-output');
    clearNode(container);

    const items = [
      { key: 'Scheme', value: data.scheme },
      { key: 'Host', value: data.host },
      { key: 'Port', value: data.port },
      { key: 'Path', value: data.path },
      { key: 'Fragment', value: data.fragment },
      { key: 'Raw Query', value: data.raw_query }
    ];
    container.appendChild(renderKVGrid(items));

    const params = Array.isArray(data.params) ? data.params : [];
    const card = el('div', { className: 'card' });
    card.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el('span', { className: 'card-title', textContent: `Query Parameters (${params.length})` })
      )
    );
    if (params.length === 0) {
      card.appendChild(el('div', { className: 'card-body muted', textContent: 'No query parameters present.' }));
    } else {
      const table = el('table', { className: 'data-table' });
      table.appendChild(el('thead', null, el('tr', null, el('th', null, 'Key'), el('th', null, 'Value'), el('th', null, ''))));
      const tbody = el('tbody');
      for (const p of params) {
        tbody.appendChild(
          el(
            'tr',
            null,
            el('td', { className: 'mono-cell', textContent: p.key }),
            el('td', { className: 'mono-cell', textContent: p.value }),
            el('td', null, makeCopyMiniBtn(p.value))
          )
        );
      }
      table.appendChild(tbody);
      card.appendChild(el('div', { className: 'table-wrap' }, table));
    }
    container.appendChild(card);

    state.lastCopyText.url = JSON.stringify(data, null, 2);
  }

  function renderIdOutput(data) {
    const container = $('id-output');
    clearNode(container);

    if (state.idOp === 'generate') {
      const ids = Array.isArray(data.ids) ? data.ids : [];
      if (ids.length === 0) {
        container.appendChild(emptyState('No IDs generated.'));
        state.lastCopyText.id = '';
        return;
      }
      const card = el('div', { className: 'card' });
      card.appendChild(
        el(
          'div',
          { className: 'card-header' },
          el('span', { className: 'card-title', textContent: `Generated ${state.idKind.toUpperCase()} (${ids.length})` }),
          makeCopyMiniBtn(ids.join('\n'), 'Copy all')
        )
      );
      const list = el('div', { className: 'id-list' });
      for (const id of ids) {
        list.appendChild(
          el('div', { className: 'id-row' }, el('span', { className: 'id-val', textContent: id }), makeCopyMiniBtn(id))
        );
      }
      card.appendChild(list);
      container.appendChild(card);
      state.lastCopyText.id = ids.join('\n');
      return;
    }

    const info = data.inspected || {};
    container.appendChild(
      renderKVGrid([
        { key: 'Kind', value: info.kind },
        { key: 'Version', value: info.version },
        { key: 'Variant', value: info.variant },
        { key: 'Timestamp', value: info.timestamp },
        { key: 'Unix (ms)', value: info.unix_ms },
        { key: 'Hex', value: info.hex }
      ])
    );
    state.lastCopyText.id = JSON.stringify(info, null, 2);
  }

  function renderCidrOutput(data) {
    const container = $('cidr-output');
    clearNode(container);

    const top = el('div', { className: 'summary-banner' });
    const badges = el('div', { className: 'badge-row' });
    if (data.ip_version) badges.appendChild(badge(`IPv${String(data.ip_version).replace(/^ipv/i, '')}`, 'accent'));
    if (data.scope) badges.appendChild(badge(data.scope, 'neutral'));
    if ($('cidr-contains').value.trim() && typeof data.contains_ip === 'boolean') {
      badges.appendChild(
        data.contains_ip ? badge('IP is in subnet', 'success') : badge('IP not in subnet', 'danger')
      );
    }
    top.appendChild(badges);
    container.appendChild(top);

    const items = [
      { key: 'CIDR', value: data.cidr },
      { key: 'Network Address', value: data.network },
      { key: 'Broadcast Address', value: data.broadcast },
      { key: 'Netmask', value: data.netmask },
      { key: 'Wildcard Mask', value: data.wildcard },
      { key: 'First Host', value: data.first_host },
      { key: 'Last Host', value: data.last_host },
      { key: 'Total Addresses', value: data.total_addresses },
      { key: 'Usable Hosts', value: data.usable_hosts }
    ];
    container.appendChild(renderKVGrid(items));

    state.lastCopyText.cidr = items
      .filter((i) => i.value !== undefined && i.value !== null && i.value !== '')
      .map((i) => `${i.key}: ${i.value}`)
      .join('\n');
  }

  function renderRefOutput(data) {
    const container = $('ref-output');
    clearNode(container);

    if (state.refKind === 'chmod') {
      syncChmodCheckboxesFromOctal(data.octal);
      const items = [
        { key: 'Octal', value: data.octal },
        { key: 'Symbolic', value: data.symbolic },
        { key: 'Owner (u)', value: data.owner },
        { key: 'Group (g)', value: data.group },
        { key: 'Other (o)', value: data.other },
        { key: 'Special', value: data.special }
      ];
      container.appendChild(renderKVGrid(items));
      state.lastCopyText.ref = `${data.octal || ''} (${data.symbolic || ''})`.trim();
      return;
    }

    const matches = Array.isArray(data.matches) ? data.matches : [];
    if (matches.length === 0) {
      container.appendChild(emptyState('No matching HTTP status codes found.'));
      state.lastCopyText.ref = '';
      return;
    }

    const table = el('table', { className: 'data-table' });
    table.appendChild(
      el(
        'thead',
        null,
        el('tr', null, el('th', null, 'Code'), el('th', null, 'Name'), el('th', null, 'Category'), el('th', null, 'Description'))
      )
    );
    const tbody = el('tbody');
    for (const m of matches) {
      const codeNum = Number(m.code) || 0;
      const variant =
        codeNum >= 500 ? 'danger' : codeNum >= 400 ? 'warning' : codeNum >= 300 ? 'accent' : codeNum >= 200 ? 'success' : 'neutral';
      tbody.appendChild(
        el(
          'tr',
          null,
          el('td', null, badge(String(m.code), variant)),
          el('td', { className: 'mono-cell', textContent: m.name || '' }),
          el('td', { className: 'muted', textContent: m.category || '' }),
          el('td', { textContent: m.description || '' })
        )
      );
    }
    table.appendChild(tbody);
    container.appendChild(
      el(
        'div',
        { className: 'card' },
        el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: `HTTP Status Reference (${matches.length})` })),
        el('div', { className: 'table-wrap' }, table)
      )
    );
    state.lastCopyText.ref = matches.map((m) => `${m.code} ${m.name}: ${m.description}`).join('\n');
  }

  /* ---------- Chmod Matrix Sync ---------- */

  function syncChmodCheckboxesFromOctal(octalStr) {
    if (!octalStr) return;
    const clean = String(octalStr).trim().replace(/^0o/i, '');
    if (!/^[0-7]{3,4}$/.test(clean)) return;
    const val = parseInt(clean, 8);
    const boxes = document.querySelectorAll('#chmod-matrix input[data-chmod-bit]');
    for (const box of boxes) {
      const bit = Number(box.dataset.chmodBit);
      box.checked = (val & bit) === bit;
    }
  }

  function computeOctalFromCheckboxes() {
    let total = 0;
    const boxes = document.querySelectorAll('#chmod-matrix input[data-chmod-bit]');
    for (const box of boxes) {
      if (box.checked) total |= Number(box.dataset.chmodBit);
    }
    const special = (total >> 9) & 7;
    const perm = total & 0o777;
    const permStr = perm.toString(8).padStart(3, '0');
    return special > 0 ? `${special}${permStr}` : `0${permStr}`;
  }

  /* ---------- Segmented / Mode Setters ---------- */

  function setActiveSegButton(groupSelector, attrName, value) {
    const btns = document.querySelectorAll(`${groupSelector} [${attrName}]`);
    for (const b of btns) {
      b.classList.toggle('is-active', b.getAttribute(attrName) === value);
    }
  }

  function setJsonMode(mode) {
    state.jsonMode = mode;
    setActiveSegButton('#json-mode-group', 'data-json-mode', mode);
  }

  function setDiffMode(mode) {
    state.diffMode = mode;
    setActiveSegButton('#diff-mode-group', 'data-diff-mode', mode);
  }

  function setConvertTo(to) {
    state.convertTo = to;
    setActiveSegButton('#convert-to-group', 'data-convert-to', to);
  }

  function setCodecKind(kind) {
    state.codecKind = kind;
    setActiveSegButton('#codec-kind-group', 'data-codec', kind);
  }

  function setCodecOp(op) {
    state.codecOp = op;
    setActiveSegButton('#codec-op-group', 'data-codec-op', op);
  }

  function setIdOp(op) {
    state.idOp = op;
    setActiveSegButton('#id-op-group', 'data-id-op', op);
    $('id-gen-controls').hidden = op !== 'generate';
    $('id-inspect-controls').hidden = op !== 'inspect';
  }

  function setIdKind(kind) {
    state.idKind = kind;
    setActiveSegButton('#id-kind-group', 'data-id-kind', kind);
  }

  function setTextOp(op) {
    state.textOp = op;
    setActiveSegButton('#text-ops-group', 'data-text-op', op);
  }

  function setRefKind(kind) {
    state.refKind = kind;
    setActiveSegButton('#ref-kind-group', 'data-ref-kind', kind);
    $('ref-chmod-panel').hidden = kind !== 'chmod';
    $('ref-http-panel').hidden = kind !== 'http';
  }

  function renderMcpOutput(data) {
    const container = $('mcp-output');
    clearNode(container);

    const statusBar = el('div', { className: 'summary-banner' });
    const badges = el('div', { className: 'badge-row' });
    if (data.format) badges.appendChild(badge(data.format, 'accent'));
    badges.appendChild(badge(`${data.frame_count || 0} frame(s)`, 'neutral'));
    if (data.method_count) badges.appendChild(badge(`${data.method_count} method(s)`, 'neutral'));
    if (data.issue_count > 0) {
      badges.appendChild(badge(`${data.issue_count} schema/protocol issue(s)`, 'warning'));
    } else {
      badges.appendChild(badge('Schema valid', 'success'));
    }
    statusBar.appendChild(badges);
    container.appendChild(statusBar);

    const toolNames = Array.isArray(data.tool_names) ? data.tool_names : [];
    if (toolNames.length > 0) {
      const chips = el('div', { className: 'chip-list' });
      for (const name of toolNames) {
        chips.appendChild(el('span', { className: 'chip-tag', textContent: name }));
      }
      container.appendChild(
        el('div', { className: 'card' },
          el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: `Detected Tools (${toolNames.length})` })),
          el('div', { className: 'card-body' }, chips)
        )
      );
    }

    const issues = Array.isArray(data.issues) ? data.issues : [];
    if (issues.length > 0) {
      const list = el('div', { className: 'id-list' });
      for (const iss of issues) {
        list.appendChild(el('div', { className: 'id-row' }, el('span', { className: 'mono-cell', textContent: iss })));
      }
      container.appendChild(
        el('div', { className: 'card' },
          el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: `Validation Issues (${issues.length})` })),
          list
        )
      );
    }

    const frames = Array.isArray(data.frames) ? data.frames : [];
    if (frames.length > 0) {
      const table = el('table', { className: 'data-table' });
      table.appendChild(
        el('thead', null, el('tr', null, el('th', null, '#'), el('th', null, 'Kind'), el('th', null, 'ID'), el('th', null, 'Summary')))
      );
      const tbody = el('tbody');
      for (const f of frames) {
        const variant = f.kind === 'error' ? 'danger' : f.kind === 'request' ? 'accent' : f.kind === 'response' ? 'success' : 'neutral';
        tbody.appendChild(
          el('tr', null,
            el('td', { className: 'mono-cell', textContent: String(f.index || '') }),
            el('td', null, badge(f.kind || 'unknown', variant)),
            el('td', { className: 'mono-cell', textContent: f.id || '—' }),
            el('td', { className: 'mono-cell', textContent: f.summary || '' })
          )
        );
      }
      table.appendChild(tbody);
      container.appendChild(
        el('div', { className: 'card' },
          el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: `Decoded Frames (${frames.length})` })),
          el('div', { className: 'table-wrap' }, table)
        )
      );
    }

    if (data.formatted) {
      container.appendChild(renderCodeCard('Pretty JSON Frames', data.formatted));
    }
    state.lastCopyText.mcp = data.formatted || JSON.stringify(data, null, 2);
  }

  function renderSseOutput(data) {
    const container = $('sse-output');
    clearNode(container);

    const statusBar = el('div', { className: 'summary-banner' });
    const badges = el('div', { className: 'badge-row' });
    if (data.flavor) badges.appendChild(badge(data.flavor, 'accent'));
    badges.appendChild(badge(`${data.event_count || 0} event(s)`, 'neutral'));
    if (data.model) badges.appendChild(badge(data.model, 'neutral'));
    if (data.finish_reason) badges.appendChild(badge(`finish: ${data.finish_reason}`, 'neutral'));
    if (data.done) badges.appendChild(badge('[DONE]', 'success'));
    statusBar.appendChild(badges);
    container.appendChild(statusBar);

    if (data.reasoning) {
      container.appendChild(renderCodeCard('Reassembled Reasoning / Thinking', data.reasoning));
    }
    if (data.text) {
      container.appendChild(renderCodeCard('Reassembled Assistant Text', data.text));
    }

    const toolCalls = Array.isArray(data.tool_calls) ? data.tool_calls : [];
    if (toolCalls.length > 0) {
      const table = el('table', { className: 'data-table' });
      table.appendChild(
        el('thead', null, el('tr', null, el('th', null, '#'), el('th', null, 'Tool'), el('th', null, 'Call ID'), el('th', null, 'Arguments')))
      );
      const tbody = el('tbody');
      for (const tc of toolCalls) {
        tbody.appendChild(
          el('tr', null,
            el('td', { className: 'mono-cell', textContent: String(tc.index ?? '') }),
            el('td', { className: 'mono-cell', textContent: tc.name || '' }),
            el('td', { className: 'mono-cell', textContent: tc.id || '—' }),
            el('td', { className: 'mono-cell', textContent: tc.arguments || '' })
          )
        );
      }
      table.appendChild(tbody);
      container.appendChild(
        el('div', { className: 'card' },
          el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: `Reassembled Tool Calls (${toolCalls.length})` })),
          el('div', { className: 'table-wrap' }, table)
        )
      );
    }

    if (data.usage) {
      container.appendChild(renderCodeCard('Token Usage Metadata', data.usage));
    }

    const events = Array.isArray(data.events) ? data.events : [];
    if (events.length > 0) {
      const table = el('table', { className: 'data-table' });
      table.appendChild(
        el('thead', null, el('tr', null, el('th', null, '#'), el('th', null, 'Event'), el('th', null, 'Payload Preview')))
      );
      const tbody = el('tbody');
      for (const ev of events.slice(0, 60)) {
        const preview = (ev.data || '').length > 140 ? `${ev.data.slice(0, 140)}…` : (ev.data || '');
        tbody.appendChild(
          el('tr', null,
            el('td', { className: 'mono-cell', textContent: String(ev.index || '') }),
            el('td', null, badge(ev.event || 'message', ev.done ? 'success' : 'neutral')),
            el('td', { className: 'mono-cell', textContent: preview })
          )
        );
      }
      table.appendChild(tbody);
      container.appendChild(
        el('div', { className: 'card' },
          el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: `Event Timeline (${events.length})` })),
          el('div', { className: 'table-wrap' }, table)
        )
      );
    }

    state.lastCopyText.sse = data.text || JSON.stringify(data, null, 2);
  }

  function renderTokensOutput(data) {
    const container = $('tokens-output');
    clearNode(container);

    const statusBar = el('div', { className: 'summary-banner' });
    const badges = el('div', { className: 'badge-row' });
    badges.appendChild(badge(`~${data.estimated_tokens || 0} tokens`, 'accent'));
    if (data.content_profile) badges.appendChild(badge(data.content_profile, 'neutral'));
    if (data.chars_per_token) badges.appendChild(badge(`${data.chars_per_token} chars/tok`, 'neutral'));
    statusBar.appendChild(badges);
    if (data.estimate_note) {
      statusBar.appendChild(el('span', { className: 'muted', textContent: data.estimate_note }));
    }
    container.appendChild(statusBar);

    container.appendChild(renderKVGrid([
      { key: 'Estimated Tokens', value: data.estimated_tokens },
      { key: 'Bytes', value: data.bytes },
      { key: 'Characters', value: data.chars },
      { key: 'Words', value: data.words },
      { key: 'Lines', value: data.lines },
      { key: 'Chars / Token', value: data.chars_per_token }
    ]));

    const models = Array.isArray(data.models) ? data.models : [];
    if (models.length > 0) {
      const table = el('table', { className: 'data-table' });
      table.appendChild(
        el('thead', null, el('tr', null,
          el('th', null, 'Model'),
          el('th', null, 'Provider'),
          el('th', null, 'Context Window'),
          el('th', null, 'Context %'),
          el('th', null, 'Input Cost'),
          el('th', null, 'Output Cost')
        ))
      );
      const tbody = el('tbody');
      for (const m of models) {
        tbody.appendChild(
          el('tr', null,
            el('td', { className: 'mono-cell', textContent: m.model || '' }),
            el('td', { className: 'muted', textContent: m.provider || '' }),
            el('td', { className: 'mono-cell', textContent: Number(m.context_window || 0).toLocaleString() }),
            el('td', { className: 'mono-cell', textContent: `${Number(m.context_pct || 0).toFixed(3)}%` }),
            el('td', { className: 'mono-cell', textContent: `$${Number(m.input_cost_usd || 0).toFixed(6)}` }),
            el('td', { className: 'mono-cell', textContent: `$${Number(m.output_cost_usd || 0).toFixed(6)}` })
          )
        );
      }
      table.appendChild(tbody);
      container.appendChild(
        el('div', { className: 'card' },
          el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: `Frontier Model Cost & Context (${models.length})` })),
          el('div', { className: 'table-wrap' }, table)
        )
      );
    }

    state.lastCopyText.tokens = JSON.stringify(data, null, 2);
  }

  function setRedactStyle(style) {
    state.redactStyle = style;
    setActiveSegButton('#redact-style-group', 'data-redact-style', style);
  }

  function setKeygenKind(kind) {
    state.keygenKind = kind;
    setActiveSegButton('#keygen-kind-group', 'data-keygen-kind', kind);
  }

  function setStructTarget(target) {
    state.structTarget = target;
    setActiveSegButton('#struct-target-group', 'data-struct-target', target);
  }

  function renderRedactOutput(data) {
    const container = $('redact-output');
    clearNode(container);

    const statusBar = el('div', { className: 'summary-banner' });
    const badges = el('div', { className: 'badge-row' });
    if (data.clean) {
      badges.appendChild(badge('Clean · 0 secrets found', 'success'));
    } else {
      badges.appendChild(badge(`${data.finding_count || 0} item(s) redacted`, 'warning'));
      badges.appendChild(badge(`${data.unique_kinds || 0} category(s)`, 'accent'));
    }
    if (data.style) badges.appendChild(badge(`style: ${data.style}`, 'neutral'));
    statusBar.appendChild(badges);
    container.appendChild(statusBar);

    const findings = Array.isArray(data.findings) ? data.findings : [];
    if (findings.length > 0) {
      const rows = findings.map((f) => ({
        key: `${f.kind} (×${f.count})`,
        value: Array.isArray(f.samples) && f.samples.length > 0 ? f.samples.join(', ') : 'redacted'
      }));
      container.appendChild(renderKVGrid(rows));
    }

    container.appendChild(renderCodeCard('Safe Redacted Output', data.redacted || ''));
    state.lastCopyText.redact = data.redacted || '';
  }

  function renderKeygenOutput(data) {
    const container = $('keygen-output');
    clearNode(container);

    const statusBar = el('div', { className: 'summary-banner' });
    const badges = el('div', { className: 'badge-row' });
    if (data.algorithm) badges.appendChild(badge(data.algorithm, 'accent'));
    if (data.entropy_bits) badges.appendChild(badge(`${data.entropy_bits}-bit CSPRNG`, 'success'));
    statusBar.appendChild(badges);
    container.appendChild(statusBar);

    if (data.fingerprint) {
      container.appendChild(renderKVGrid([{ key: 'SHA-256 Fingerprint', value: data.fingerprint }]));
    }
    if (data.public_key && data.private_key) {
      const split = el('div', { className: 'split-2' });
      split.appendChild(renderCodeCard('Public Key (PKIX PEM)', data.public_key));
      split.appendChild(renderCodeCard('Private Key (PKCS#8 PEM)', data.private_key));
      container.appendChild(split);
      state.lastCopyText.keygen = `${data.public_key}\n${data.private_key}`;
      return;
    }

    const values = Array.isArray(data.values) ? data.values : [];
    if (values.length > 0) {
      const list = el('div', { className: 'id-list' });
      values.forEach((v) => {
        list.appendChild(el('div', { className: 'id-row' }, el('span', { className: 'mono-cell', textContent: v }), makeCopyMiniBtn(v)));
      });
      container.appendChild(el('div', { className: 'card' },
        el('div', { className: 'card-header' }, el('span', { className: 'card-title', textContent: `Generated (${values.length})` }), makeCopyMiniBtn(values.join('\n'), 'Copy all')),
        list
      ));
      state.lastCopyText.keygen = values.join('\n');
    } else {
      state.lastCopyText.keygen = '';
    }
  }

  /* ---------- Local Snippet History (localStorage, Zero Egress) ---------- */

  const HISTORY_STORAGE_KEY = 'devpad-history-v1';
  const HISTORY_MAX = 8;
  const HISTORY_INPUT_MAP = {
    inspect: () => $('inspect-input').value,
    mcp: () => $('mcp-input').value,
    sse: () => $('sse-input').value,
    tokens: () => $('tokens-input').value,
    json: () => $('json-input').value,
    convert: () => $('convert-input').value,
    struct: () => $('struct-input').value,
    cron: () => $('cron-expr').value,
    time: () => $('time-input').value,
    url: () => $('url-input').value,
    cidr: () => $('cidr-input').value
  };
  const HISTORY_APPLY_MAP = {
    inspect: (v) => { $('inspect-input').value = v; },
    mcp: (v) => { $('mcp-input').value = v; },
    sse: (v) => { $('sse-input').value = v; },
    tokens: (v) => { $('tokens-input').value = v; },
    json: (v) => { $('json-input').value = v; },
    convert: (v) => { $('convert-input').value = v; },
    struct: (v) => { $('struct-input').value = v; },
    cron: (v) => { $('cron-expr').value = v; },
    time: (v) => { $('time-input').value = v; },
    url: (v) => { $('url-input').value = v; },
    cidr: (v) => { $('cidr-input').value = v; }
  };

  function loadHistory() {
    try {
      const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
      if (!raw) return [];
      const arr = JSON.parse(raw);
      return Array.isArray(arr) ? arr : [];
    } catch (_) {
      return [];
    }
  }

  function saveHistoryList(items) {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(items.slice(0, HISTORY_MAX)));
    } catch (_) {
      // Ignore storage quota/private mode errors
    }
  }

  function recordHistory(toolId) {
    const getter = HISTORY_INPUT_MAP[toolId];
    if (!getter) return;
    const raw = (getter() || '').trim();
    if (!raw || raw.length > 4096) return;
    const list = loadHistory().filter((item) => !(item.tool === toolId && item.val === raw));
    list.unshift({ tool: toolId, val: raw, ts: Date.now() });
    saveHistoryList(list);
    renderHistory();
  }

  function renderHistory() {
    const box = $('sidebar-history');
    const listEl = $('history-list');
    if (!box || !listEl) return;
    const items = loadHistory();
    clearNode(listEl);
    if (items.length === 0) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    for (const item of items) {
      const preview = String(item.val || '').replace(/\s+/g, ' ').slice(0, 32);
      listEl.appendChild(
        el('button', {
          type: 'button',
          className: 'history-item',
          title: preview,
          onClick: () => {
            const apply = HISTORY_APPLY_MAP[item.tool];
            if (!apply) return;
            apply(item.val);
            switchTool(item.tool, true);
          }
        },
        el('span', { className: 'history-item-tool', textContent: item.tool }),
        el('span', { className: 'history-item-preview', textContent: preview })
        )
      );
    }
  }

  function clearHistory() {
    try {
      localStorage.removeItem(HISTORY_STORAGE_KEY);
    } catch (_) {
      // Ignore storage failures
    }
    renderHistory();
  }

  /* ---------- Tool Registry (22 Tools) ---------- */

  const TOOLS = {
    inspect: {
      id: 'inspect',
      name: 'Auto-Inspect',
      category: 'Inspect',
      keywords: 'auto detect smart paste mcp sse json-rpc secrets env redact jwt cert pem cron timestamp cidr uuid ulid json url base64',
      desc: 'Paste any JWT, cert, SSE stream, MCP JSON-RPC, .env secrets, cron, timestamp, CIDR, UUID/ULID, JSON, URL, or Base64 string to detect and decode it automatically.',
      focusId: 'inspect-input',
      async run() {
        const input = $('inspect-input').value.trim();
        if (!input) {
          showError('');
          clearNode($('inspect-output'));
          $('inspect-output').appendChild(emptyState('Paste input above or click Load sample to auto-detect and decode.'));
          state.lastCopyText.inspect = '';
          return;
        }
        const data = await apiPost('inspect', '/api/inspect', { input });
        if (data) renderInspectOutput(data, input);
      },
      loadSample() {
        $('inspect-input').value = SAMPLE_MCP;
      },
      clear() {
        $('inspect-input').value = '';
        clearNode($('inspect-output'));
        $('inspect-output').appendChild(emptyState('Paste input above or click Load sample to auto-detect and decode.'));
        state.lastCopyText.inspect = '';
      }
    },

    mcp: {
      id: 'mcp',
      name: 'MCP & Tool-Call Inspector',
      category: 'AI & MCP',
      keywords: 'mcp jsonrpc json-rpc tool call inputschema openai anthropic claude cursor codex stdio',
      desc: 'Decode and validate MCP JSON-RPC 2.0 frames (single, batch, NDJSON, Content-Length) and OpenAI/Anthropic tool-call schemas offline.',
      focusId: 'mcp-input',
      async run() {
        const input = $('mcp-input').value.trim();
        if (!input) {
          showError('');
          clearNode($('mcp-output'));
          $('mcp-output').appendChild(emptyState('Paste single/batch JSON-RPC 2.0 frames, NDJSON logs, Content-Length stdio traces, or OpenAI/Anthropic tool schemas.'));
          state.lastCopyText.mcp = '';
          return;
        }
        const data = await apiPost('mcp', '/api/mcp-inspect', { input });
        if (data) renderMcpOutput(data);
      },
      loadSample() {
        $('mcp-input').value = SAMPLE_MCP;
      },
      clear() {
        $('mcp-input').value = '';
        clearNode($('mcp-output'));
        $('mcp-output').appendChild(emptyState('Paste single/batch JSON-RPC 2.0 frames, NDJSON logs, Content-Length stdio traces, or OpenAI/Anthropic tool schemas.'));
        state.lastCopyText.mcp = '';
      }
    },

    sse: {
      id: 'sse',
      name: 'SSE Stream Decoder',
      category: 'AI & MCP',
      keywords: 'sse server sent events stream openai anthropic gemini mcp chunk delta tool_calls',
      desc: 'Parse raw text/event-stream (SSE) LLM/MCP streams and reassemble assistant text, reasoning, tool calls, and event timeline.',
      focusId: 'sse-input',
      async run() {
        const input = $('sse-input').value.trim();
        if (!input) {
          showError('');
          clearNode($('sse-output'));
          $('sse-output').appendChild(emptyState('Paste OpenAI, Anthropic, Gemini, or MCP SSE chunks to reassemble streamed text, reasoning, tool calls, and event timeline.'));
          state.lastCopyText.sse = '';
          return;
        }
        const data = await apiPost('sse', '/api/sse', { input });
        if (data) renderSseOutput(data);
      },
      loadSample() {
        $('sse-input').value = SAMPLE_SSE;
      },
      clear() {
        $('sse-input').value = '';
        clearNode($('sse-output'));
        $('sse-output').appendChild(emptyState('Paste OpenAI, Anthropic, Gemini, or MCP SSE chunks to reassemble streamed text, reasoning, tool calls, and event timeline.'));
        state.lastCopyText.sse = '';
      }
    },

    tokens: {
      id: 'tokens',
      name: 'LLM Token & Cost',
      category: 'AI & MCP',
      keywords: 'llm token counter cost estimator context window claude gpt gemini deepseek bpe prompt',
      desc: 'Estimate BPE token count, context window percentage, and frontier model API costs offline with zero tokenizer downloads.',
      focusId: 'tokens-input',
      async run() {
        const input = $('tokens-input').value;
        if (!input) {
          showError('');
          clearNode($('tokens-output'));
          $('tokens-output').appendChild(emptyState('Paste text or JSON above to compute deterministic offline BPE token estimates, context % usage, and API cost per model.'));
          state.lastCopyText.tokens = '';
          return;
        }
        const data = await apiPost('tokens', '/api/tokens', {
          input,
          model: $('tokens-model').value.trim()
        });
        if (data) renderTokensOutput(data);
      },
      loadSample() {
        $('tokens-model').value = '';
        $('tokens-input').value = SAMPLE_TOKENS;
      },
      clear() {
        $('tokens-model').value = '';
        $('tokens-input').value = '';
        clearNode($('tokens-output'));
        $('tokens-output').appendChild(emptyState('Paste text or JSON above to compute deterministic offline BPE token estimates, context % usage, and API cost per model.'));
        state.lastCopyText.tokens = '';
      }
    },

    jwt: {
      id: 'jwt',
      name: 'JWT Debugger',
      category: 'Security & Auth',
      keywords: 'jwt token bearer header payload claims signature hs256 rs256 hmac',
      desc: 'Decode JWT headers and claims, inspect expiration timestamps, and verify HMAC or asymmetric signatures offline.',
      focusId: 'jwt-token',
      async run() {
        const token = $('jwt-token').value.trim();
        if (!token) {
          showError('');
          clearNode($('jwt-output'));
          $('jwt-output').appendChild(emptyState('Paste a JWT to inspect its header, payload claims, expiration, and signature.'));
          state.lastCopyText.jwt = '';
          return;
        }
        const data = await apiPost('jwt', '/api/jwt', {
          token,
          secret: $('jwt-secret').value,
          public_key: $('jwt-pubkey').value
        });
        if (data) renderJwtOutput(data);
      },
      loadSample() {
        $('jwt-token').value = SAMPLE_JWT;
        $('jwt-secret').value = SAMPLE_JWT_SECRET;
        $('jwt-pubkey').value = '';
      },
      clear() {
        $('jwt-token').value = '';
        $('jwt-secret').value = '';
        $('jwt-pubkey').value = '';
        clearNode($('jwt-output'));
        $('jwt-output').appendChild(emptyState('Paste a JWT to inspect its header, payload claims, expiration, and signature.'));
        state.lastCopyText.jwt = '';
      }
    },

    cert: {
      id: 'cert',
      name: 'X.509 Cert Inspector',
      category: 'Security & Auth',
      keywords: 'x509 tls ssl pem certificate san fingerprint issuer expiry chain',
      desc: 'Parse PEM-encoded X.509 certificates and chains: subject, SANs, key usage, validity window, and SHA-256/SHA-1 fingerprints.',
      focusId: 'cert-pem',
      async run() {
        const pem = $('cert-pem').value.trim();
        if (!pem) {
          showError('');
          clearNode($('cert-output'));
          $('cert-output').appendChild(emptyState('Paste one or more PEM-encoded X.509 certificates to inspect subject, SANs, validity, and fingerprints.'));
          state.lastCopyText.cert = '';
          return;
        }
        const data = await apiPost('cert', '/api/cert', { pem });
        if (data) renderCertOutput(data);
      },
      loadSample() {
        $('cert-pem').value = SAMPLE_CERT;
      },
      clear() {
        $('cert-pem').value = '';
        clearNode($('cert-output'));
        $('cert-output').appendChild(emptyState('Paste one or more PEM-encoded X.509 certificates to inspect subject, SANs, validity, and fingerprints.'));
        state.lastCopyText.cert = '';
      }
    },

    hash: {
      id: 'hash',
      name: 'Hash & HMAC',
      category: 'Security & Auth',
      keywords: 'hash digest md5 sha1 sha256 sha512 hmac verify compare',
      desc: 'Compute MD5, SHA-1, SHA-256, SHA-512, and HMAC digests locally with constant-time digest comparison.',
      focusId: 'hash-input',
      async run() {
        const input = $('hash-input').value;
        if (!input) {
          showError('');
          clearNode($('hash-output'));
          $('hash-output').appendChild(emptyState('Enter input text to compute MD5, SHA-1, SHA-256, SHA-512, and HMAC digests.'));
          state.lastCopyText.hash = '';
          return;
        }
        const data = await apiPost('hash', '/api/hash', {
          input,
          key: $('hash-key').value,
          compare: $('hash-compare').value.trim()
        });
        if (data) renderHashOutput(data);
      },
      loadSample() {
        $('hash-input').value = 'POST /v1/webhooks/stripe\n{"event":"invoice.paid","amount":4200}';
        $('hash-key').value = 'whsec_local_test_key';
        $('hash-compare').value = '';
      },
      clear() {
        $('hash-input').value = '';
        $('hash-key').value = '';
        $('hash-compare').value = '';
        clearNode($('hash-output'));
        $('hash-output').appendChild(emptyState('Enter input text to compute MD5, SHA-1, SHA-256, SHA-512, and HMAC digests.'));
        state.lastCopyText.hash = '';
      }
    },

    json: {
      id: 'json',
      name: 'JSON Format & Query',
      category: 'Data & Formats',
      keywords: 'json format pretty minify sort keys query path jq validate',
      desc: 'Format, minify, sort keys, validate, and query nested JSON structures.',
      focusId: 'json-input',
      async run() {
        const input = $('json-input').value.trim();
        const statsBox = $('json-stats');
        const outBox = $('json-output');
        if (!input) {
          showError('');
          clearNode(statsBox);
          outBox.textContent = '';
          outBox.appendChild(el('span', { className: 'muted', textContent: 'Formatted or queried output appears here.' }));
          state.lastCopyText.json = '';
          return;
        }
        const data = await apiPost('json', '/api/json', {
          input,
          mode: state.jsonMode,
          sort_keys: $('json-sort-keys').checked,
          query: $('json-query').value.trim()
        });
        if (!data) return;
        clearNode(statsBox);
        statsBox.appendChild(data.valid ? badge('Valid JSON', 'success') : badge('Invalid JSON', 'danger'));
        if (data.stats) {
          if (data.stats.type) statsBox.appendChild(badge(data.stats.type, 'accent'));
          if (typeof data.stats.bytes === 'number') statsBox.appendChild(badge(`${data.stats.bytes} B`, 'neutral'));
          if (typeof data.stats.minified_bytes === 'number') statsBox.appendChild(badge(`min ${data.stats.minified_bytes} B`, 'neutral'));
          if (typeof data.stats.keys === 'number') statsBox.appendChild(badge(`${data.stats.keys} keys`, 'neutral'));
          if (typeof data.stats.depth === 'number') statsBox.appendChild(badge(`depth ${data.stats.depth}`, 'neutral'));
        }
        outBox.textContent = data.output || '';
        state.lastCopyText.json = data.output || '';
      },
      loadSample() {
        $('json-input').value = '{"users":[{"id":1,"email":"alex@devpad.local","active":true},{"id":2,"email":"sam@devpad.local","active":false}],"meta":{"offline":true,"version":2}}';
        $('json-query').value = '.users[0].email';
        setJsonMode('format');
      },
      clear() {
        $('json-input').value = '';
        $('json-query').value = '';
        clearNode($('json-stats'));
        $('json-output').textContent = '';
        $('json-output').appendChild(el('span', { className: 'muted', textContent: 'Formatted or queried output appears here.' }));
        state.lastCopyText.json = '';
      }
    },

    diff: {
      id: 'diff',
      name: 'JSON / Text Diff',
      category: 'Data & Formats',
      keywords: 'diff compare json text structural patch unified delta',
      desc: 'Compare JSON structurally by key path or line-by-line text with a color-coded unified diff.',
      focusId: 'diff-left',
      async run() {
        const left = $('diff-left').value;
        const right = $('diff-right').value;
        if (!left && !right) {
          showError('');
          clearNode($('diff-stats'));
          clearNode($('diff-output'));
          $('diff-output').appendChild(emptyState('Enter left and right payloads to inspect structural JSON changes and unified diff.'));
          state.lastCopyText.diff = '';
          return;
        }
        const data = await apiPost('diff', '/api/diff', {
          left,
          right,
          mode: state.diffMode
        });
        if (data) renderDiffOutput(data);
      },
      loadSample() {
        setDiffMode('auto');
        $('diff-left').value = JSON.stringify(
          { service: 'billing', replicas: 2, tls: { enabled: false }, tags: ['v1', 'internal'] },
          null,
          2
        );
        $('diff-right').value = JSON.stringify(
          { service: 'billing', replicas: 4, tls: { enabled: true, min_version: '1.3' }, tags: ['v1', 'prod'] },
          null,
          2
        );
      },
      clear() {
        $('diff-left').value = '';
        $('diff-right').value = '';
        clearNode($('diff-stats'));
        clearNode($('diff-output'));
        $('diff-output').appendChild(emptyState('Enter left and right payloads to inspect structural JSON changes and unified diff.'));
        state.lastCopyText.diff = '';
      }
    },

    convert: {
      id: 'convert',
      name: 'JSON ↔ YAML ↔ TOML',
      category: 'Data & Formats',
      keywords: 'convert json yaml yml toml config transform',
      desc: 'Convert configuration documents seamlessly between JSON, YAML, and TOML with automatic source format detection.',
      focusId: 'convert-input',
      async run() {
        const input = $('convert-input').value.trim();
        const outBox = $('convert-output');
        const metaBox = $('convert-meta');
        if (!input) {
          showError('');
          clearNode(metaBox);
          outBox.textContent = '';
          outBox.appendChild(el('span', { className: 'muted', textContent: 'Converted document appears here.' }));
          state.lastCopyText.convert = '';
          return;
        }
        const data = await apiPost('convert', '/api/convert', {
          input,
          from: $('convert-from').value,
          to: state.convertTo
        });
        if (!data) return;
        clearNode(metaBox);
        if (data.from_detected) {
          metaBox.appendChild(badge(`${data.from_detected.toUpperCase()} → ${(data.to || state.convertTo).toUpperCase()}`, 'accent'));
        }
        outBox.textContent = data.output || '';
        state.lastCopyText.convert = data.output || '';
      },
      loadSample() {
        $('convert-from').value = 'auto';
        setConvertTo('yaml');
        $('convert-input').value = SAMPLE_JSON;
      },
      clear() {
        $('convert-input').value = '';
        clearNode($('convert-meta'));
        $('convert-output').textContent = '';
        $('convert-output').appendChild(el('span', { className: 'muted', textContent: 'Converted document appears here.' }));
        state.lastCopyText.convert = '';
      }
    },

    cron: {
      id: 'cron',
      name: 'Cron Explainer',
      category: 'Time & Parsing',
      keywords: 'cron crontab schedule next runs expression @daily @hourly',
      desc: 'Translate 5-field cron expressions and macros into plain English and preview the next scheduled run times.',
      focusId: 'cron-expr',
      async run() {
        const expr = $('cron-expr').value.trim();
        if (!expr) {
          showError('');
          clearNode($('cron-output'));
          $('cron-output').appendChild(emptyState('Enter a standard 5-field cron expression or macro (@daily, @hourly) to inspect its schedule.'));
          state.lastCopyText.cron = '';
          return;
        }
        const count = Math.max(1, Math.min(50, parseInt($('cron-count').value, 10) || 10));
        const timezone = $('cron-tz').value.trim() || 'UTC';
        const data = await apiPost('cron', '/api/cron', { expr, count, timezone });
        if (data) renderCronOutput(data);
      },
      loadSample() {
        $('cron-expr').value = '*/15 9-17 * * 1-5';
        $('cron-tz').value = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
        $('cron-count').value = '10';
      },
      clear() {
        $('cron-expr').value = '';
        clearNode($('cron-output'));
        $('cron-output').appendChild(emptyState('Enter a standard 5-field cron expression or macro (@daily, @hourly) to inspect its schedule.'));
        state.lastCopyText.cron = '';
      }
    },

    time: {
      id: 'time',
      name: 'Timestamp & TZ',
      category: 'Time & Parsing',
      keywords: 'timestamp epoch unix iso8601 rfc3339 timezone date converter now',
      desc: 'Convert Unix timestamps (s/ms/μs/ns), ISO 8601 / RFC 3339 dates, and timezones with relative offsets.',
      focusId: 'time-input',
      async run() {
        const input = $('time-input').value.trim();
        if (!input) {
          showError('');
          clearNode($('time-output'));
          $('time-output').appendChild(emptyState('Enter a Unix timestamp (s/ms/μs/ns), RFC 3339 / ISO 8601 date, or click Now.'));
          state.lastCopyText.time = '';
          return;
        }
        const timezone = $('time-tz').value.trim();
        const data = await apiPost('time', '/api/time', { input, timezone });
        if (data) renderTimeOutput(data);
      },
      loadSample() {
        $('time-input').value = '1735689600';
        $('time-tz').value = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
      },
      clear() {
        $('time-input').value = '';
        clearNode($('time-output'));
        $('time-output').appendChild(emptyState('Enter a Unix timestamp (s/ms/μs/ns), RFC 3339 / ISO 8601 date, or click Now.'));
        state.lastCopyText.time = '';
      }
    },

    regex: {
      id: 'regex',
      name: 'Regex Tester',
      category: 'Time & Parsing',
      keywords: 'regex regexp pattern match capture group replace re2',
      desc: 'Test RE2 regular expressions with inline match highlighting, capture group extraction, and template replacement.',
      focusId: 'regex-pattern',
      async run() {
        const pattern = $('regex-pattern').value;
        const input = $('regex-input').value;
        if (!pattern) {
          showError('');
          clearNode($('regex-output'));
          $('regex-output').appendChild(emptyState('Enter a regex pattern and test string to highlight matches and inspect capture groups.'));
          state.lastCopyText.regex = '';
          return;
        }
        const data = await apiPost('regex', '/api/regex', {
          pattern,
          input,
          replace: $('regex-replace').value,
          replace_mode: $('regex-replace-mode').checked
        });
        if (data) renderRegexOutput(data, input);
      },
      loadSample() {
        $('regex-pattern').value = '(?P<user>[a-z0-9._-]+)@(?P<domain>[a-z0-9.-]+\\.[a-z]{2,})';
        $('regex-replace').value = '$user [at] $domain';
        $('regex-replace-mode').checked = true;
        $('regex-input').value = 'Contact alex.rivera@devpad.local or security@example.org for access.';
      },
      clear() {
        $('regex-pattern').value = '';
        $('regex-replace').value = '';
        $('regex-replace-mode').checked = false;
        $('regex-input').value = '';
        clearNode($('regex-output'));
        $('regex-output').appendChild(emptyState('Enter a regex pattern and test string to highlight matches and inspect capture groups.'));
        state.lastCopyText.regex = '';
      }
    },

    codec: {
      id: 'codec',
      name: 'Base64 / Hex / URL / HTML',
      category: 'Encoders & IDs',
      keywords: 'base64 base64url hex hexadecimal url encode decode html entity escape',
      desc: 'Encode and decode Base64, Base64URL, Hex, URL percent-encoding, and HTML entities with byte-length diagnostics.',
      focusId: 'codec-input',
      async run() {
        const input = $('codec-input').value;
        const outBox = $('codec-output');
        const metaBox = $('codec-meta');
        if (!input) {
          showError('');
          clearNode(metaBox);
          outBox.textContent = '';
          outBox.appendChild(el('span', { className: 'muted', textContent: 'Encoded or decoded output appears here.' }));
          state.lastCopyText.codec = '';
          return;
        }
        const data = await apiPost('codec', '/api/codec', {
          codec: state.codecKind,
          op: state.codecOp,
          input
        });
        if (!data) return;
        clearNode(metaBox);
        if (typeof data.input_bytes === 'number' && typeof data.output_bytes === 'number') {
          metaBox.appendChild(badge(`${data.input_bytes} B → ${data.output_bytes} B`, 'neutral'));
        }
        if (typeof data.utf8_valid === 'boolean') {
          metaBox.appendChild(badge(data.utf8_valid ? 'UTF-8 valid' : 'Binary / non-UTF-8', data.utf8_valid ? 'success' : 'warning'));
        }
        outBox.textContent = data.output || '';
        state.lastCopyText.codec = data.output || '';
      },
      loadSample() {
        setCodecKind('base64');
        setCodecOp('encode');
        $('codec-input').value = '{"tool":"devpad","mode":"offline","zero_egress":true}';
      },
      clear() {
        $('codec-input').value = '';
        clearNode($('codec-meta'));
        $('codec-output').textContent = '';
        $('codec-output').appendChild(el('span', { className: 'muted', textContent: 'Encoded or decoded output appears here.' }));
        state.lastCopyText.codec = '';
      }
    },

    url: {
      id: 'url',
      name: 'URL Parser',
      category: 'Encoders & IDs',
      keywords: 'url uri parse query params host port scheme path fragment',
      desc: 'Break down any URL into scheme, host, port, path, fragment, and decoded query parameter pairs.',
      focusId: 'url-input',
      async run() {
        const input = $('url-input').value.trim();
        if (!input) {
          showError('');
          clearNode($('url-output'));
          $('url-output').appendChild(emptyState('Paste a URL to decompose scheme, host, port, path, fragment, and decoded query parameters.'));
          state.lastCopyText.url = '';
          return;
        }
        const data = await apiPost('url', '/api/url', { input });
        if (data) renderUrlOutput(data);
      },
      loadSample() {
        $('url-input').value = 'https://api.devpad.local:8443/v2/events?env=production&filter=status%3Derror&limit=50#trace-9';
      },
      clear() {
        $('url-input').value = '';
        clearNode($('url-output'));
        $('url-output').appendChild(emptyState('Paste a URL to decompose scheme, host, port, path, fragment, and decoded query parameters.'));
        state.lastCopyText.url = '';
      }
    },

    id: {
      id: 'id',
      name: 'UUID & ULID',
      category: 'Encoders & IDs',
      keywords: 'uuid uuidv4 uuidv7 ulid guid generate inspect timestamp',
      desc: 'Generate batches of UUIDv4, time-sortable UUIDv7, or ULID identifiers, and inspect embedded timestamps and variants.',
      focusId: 'id-count',
      async run() {
        if (state.idOp === 'inspect') {
          const input = $('id-input').value.trim();
          if (!input) {
            showError('');
            clearNode($('id-output'));
            $('id-output').appendChild(emptyState('Enter a UUID or ULID to inspect version, variant, and embedded timestamp.'));
            state.lastCopyText.id = '';
            return;
          }
          const data = await apiPost('id', '/api/id', { op: 'inspect', input });
          if (data) renderIdOutput(data);
          return;
        }

        const count = Math.max(1, Math.min(100, parseInt($('id-count').value, 10) || 5));
        const data = await apiPost('id', '/api/id', {
          op: 'generate',
          kind: state.idKind,
          count
        });
        if (data) renderIdOutput(data);
      },
      loadSample() {
        if (state.idOp === 'inspect') {
          $('id-input').value = '01JFE8Z4K1M9R7B2C3D4E5F6G7';
        } else {
          setIdKind('uuidv7');
          $('id-count').value = '5';
        }
      },
      clear() {
        $('id-input').value = '';
        clearNode($('id-output'));
        $('id-output').appendChild(emptyState('Generate UUIDv4, UUIDv7, or ULID batches, or switch to Inspect to decode timestamp and version metadata.'));
        state.lastCopyText.id = '';
      }
    },

    cidr: {
      id: 'cidr',
      name: 'CIDR & Subnet',
      category: 'Network & Text',
      keywords: 'cidr subnet ip ipv4 ipv6 netmask wildcard broadcast network range contains',
      desc: 'Calculate IPv4/IPv6 network, broadcast, netmask, wildcard, usable host range, scope, and IP membership.',
      focusId: 'cidr-input',
      async run() {
        const cidr = $('cidr-input').value.trim();
        if (!cidr) {
          showError('');
          clearNode($('cidr-output'));
          $('cidr-output').appendChild(emptyState('Enter a CIDR block to compute network, broadcast, netmask, wildcard, usable host range, and address count.'));
          state.lastCopyText.cidr = '';
          return;
        }
        const data = await apiPost('cidr', '/api/cidr', {
          cidr,
          contains: $('cidr-contains').value.trim()
        });
        if (data) renderCidrOutput(data);
      },
      loadSample() {
        $('cidr-input').value = '10.24.0.0/20';
        $('cidr-contains').value = '10.24.5.17';
      },
      clear() {
        $('cidr-input').value = '';
        $('cidr-contains').value = '';
        clearNode($('cidr-output'));
        $('cidr-output').appendChild(emptyState('Enter a CIDR block to compute network, broadcast, netmask, wildcard, usable host range, and address count.'));
        state.lastCopyText.cidr = '';
      }
    },

    text: {
      id: 'text',
      name: 'Text & Case',
      category: 'Network & Text',
      keywords: 'text case snake camel pascal kebab upper lower title sort dedupe trim reverse words lines',
      desc: 'Convert identifier casing, sort/dedupe/trim/reverse lines, and inspect byte, character, word, and line counts.',
      focusId: 'text-input',
      async run() {
        const input = $('text-input').value;
        const outBox = $('text-output');
        const statsBox = $('text-stats');
        if (!input) {
          showError('');
          clearNode(statsBox);
          outBox.textContent = '';
          outBox.appendChild(el('span', { className: 'muted', textContent: 'Transformed text and byte/char/word/line counts appear here.' }));
          state.lastCopyText.text = '';
          return;
        }
        const data = await apiPost('text', '/api/text', { input, op: state.textOp });
        if (!data) return;
        clearNode(statsBox);
        if (data.stats) {
          statsBox.appendChild(badge(`${data.stats.bytes ?? 0} B`, 'neutral'));
          statsBox.appendChild(badge(`${data.stats.chars ?? 0} chars`, 'neutral'));
          statsBox.appendChild(badge(`${data.stats.words ?? 0} words`, 'neutral'));
          statsBox.appendChild(badge(`${data.stats.lines ?? 0} lines`, 'neutral'));
        }
        outBox.textContent = data.output || '';
        state.lastCopyText.text = data.output || '';
      },
      loadSample() {
        setTextOp('snake');
        $('text-input').value = 'maxRetryAttemptCount\nHttpResponseHeader\nuser-session-token';
      },
      clear() {
        $('text-input').value = '';
        clearNode($('text-stats'));
        $('text-output').textContent = '';
        $('text-output').appendChild(el('span', { className: 'muted', textContent: 'Transformed text and byte/char/word/line counts appear here.' }));
        state.lastCopyText.text = '';
      }
    },

    ref: {
      id: 'ref',
      name: 'Chmod & HTTP Ref',
      category: 'Network & Text',
      keywords: 'chmod permissions octal symbolic rwx http status 429 502 404 200 reference',
      desc: 'Interactive Unix chmod bitmask calculator and searchable HTTP status code reference.',
      focusId: 'ref-chmod-input',
      async run() {
        const input = state.refKind === 'chmod' ? $('ref-chmod-input').value.trim() : $('ref-http-input').value.trim();
        if (state.refKind === 'chmod' && !input) {
          showError('');
          clearNode($('ref-output'));
          $('ref-output').appendChild(emptyState('Enter a chmod value (e.g. 755 or rwxr-xr-x) or toggle permission bits above.'));
          state.lastCopyText.ref = '';
          return;
        }
        const data = await apiPost('ref', '/api/ref', { kind: state.refKind, input });
        if (data) renderRefOutput(data);
      },
      loadSample() {
        if (state.refKind === 'chmod') {
          $('ref-chmod-input').value = '0755';
        } else {
          $('ref-http-input').value = '429';
        }
      },
      clear() {
        if (state.refKind === 'chmod') {
          $('ref-chmod-input').value = '';
          syncChmodCheckboxesFromOctal('0000');
        } else {
          $('ref-http-input').value = '';
        }
        clearNode($('ref-output'));
        $('ref-output').appendChild(emptyState('Enter a chmod value (e.g. 755) or search HTTP status codes.'));
        state.lastCopyText.ref = '';
      }
    },

    redact: {
      id: 'redact',
      name: 'Secret & PII Redactor',
      category: 'AI & MCP',
      keywords: 'redact scrub secret api key token env pii openai anthropic github aws jwt pem password email ip llm',
      desc: 'Deterministically strip API keys, JWTs, PEM private keys, DB passwords, emails, and IPv4s before sharing with an LLM.',
      focusId: 'redact-input',
      async run() {
        const input = $('redact-input').value;
        if (!input.trim()) {
          showError('');
          clearNode($('redact-output'));
          $('redact-output').appendChild(emptyState('Paste sensitive text above to scrub OpenAI/Anthropic/GitHub/AWS keys, JWTs, PEM keys, DB passwords, emails, and IPv4s offline.'));
          state.lastCopyText.redact = '';
          return;
        }
        const data = await apiPost('redact', '/api/redact', {
          input,
          style: state.redactStyle,
          keep_emails: $('redact-keep-emails').checked,
          keep_ips: $('redact-keep-ips').checked
        });
        if (data) renderRedactOutput(data);
      },
      loadSample() {
        setRedactStyle('placeholder');
        $('redact-keep-emails').checked = false;
        $('redact-keep-ips').checked = false;
        $('redact-input').value = SAMPLE_SECRETS;
      },
      clear() {
        $('redact-input').value = '';
        clearNode($('redact-output'));
        $('redact-output').appendChild(emptyState('Paste sensitive text above to scrub OpenAI/Anthropic/GitHub/AWS keys, JWTs, PEM keys, DB passwords, emails, and IPv4s offline.'));
        state.lastCopyText.redact = '';
      }
    },

    keygen: {
      id: 'keygen',
      name: 'Keypair & Secret Gen',
      category: 'Security & Auth',
      keywords: 'keygen keypair ed25519 ecdsa p256 pem token api key hex secret password csprng',
      desc: 'Generate Ed25519 or ECDSA P-256 PEM keypairs, prefixed API tokens, hex HMAC secrets, and unbiased CSPRNG passwords offline.',
      focusId: 'keygen-prefix',
      async run() {
        const length = Math.max(8, Math.min(128, parseInt($('keygen-length').value, 10) || 24));
        const count = Math.max(1, Math.min(20, parseInt($('keygen-count').value, 10) || 3));
        const data = await apiPost('keygen', '/api/keygen', {
          kind: state.keygenKind,
          prefix: $('keygen-prefix').value,
          length,
          count
        });
        if (data) renderKeygenOutput(data);
      },
      loadSample() {
        setKeygenKind('ed25519');
        $('keygen-prefix').value = 'sk_dev_';
        $('keygen-length').value = '24';
        $('keygen-count').value = '3';
      },
      clear() {
        clearNode($('keygen-output'));
        $('keygen-output').appendChild(emptyState('Click Generate or Run to create Ed25519/ECDSA PEM keypairs, prefixed API tokens, hex HMAC secrets, or passwords offline.'));
        state.lastCopyText.keygen = '';
      }
    },

    struct: {
      id: 'struct',
      name: 'JSON → Go / TS / Schema',
      category: 'Data & Formats',
      keywords: 'json struct go golang typescript interface schema codegen types',
      desc: 'Infer Go structs (with json tags & omitempty), TypeScript interfaces, or JSON Schema (2020-12) from a JSON sample offline.',
      focusId: 'struct-input',
      async run() {
        const input = $('struct-input').value.trim();
        const outBox = $('struct-output');
        const metaBox = $('struct-meta');
        if (!input) {
          showError('');
          clearNode(metaBox);
          outBox.textContent = '';
          outBox.appendChild(el('span', { className: 'muted', textContent: 'Go structs, TypeScript interfaces, or JSON Schema appear here.' }));
          state.lastCopyText.struct = '';
          return;
        }
        const data = await apiPost('struct', '/api/struct', {
          input,
          target: state.structTarget,
          name: $('struct-name').value.trim() || 'Root'
        });
        if (!data) return;
        clearNode(metaBox);
        if (data.target) metaBox.appendChild(badge(data.target.toUpperCase(), 'accent'));
        if (typeof data.type_count === 'number') metaBox.appendChild(badge(`${data.type_count} type(s)`, 'neutral'));
        outBox.textContent = data.output || '';
        state.lastCopyText.struct = data.output || '';
      },
      loadSample() {
        setStructTarget('go');
        $('struct-name').value = 'SessionTrace';
        $('struct-input').value = SAMPLE_STRUCT;
      },
      clear() {
        $('struct-input').value = '';
        clearNode($('struct-meta'));
        $('struct-output').textContent = '';
        $('struct-output').appendChild(el('span', { className: 'muted', textContent: 'Go structs, TypeScript interfaces, or JSON Schema appear here.' }));
        state.lastCopyText.struct = '';
      }
    }
  };

  const TOOL_LIST = Object.values(TOOLS);

  /* ---------- Navigation & Scheduling ---------- */

  function scheduleRun(toolId) {
    window.clearTimeout(state.debounceTimers[toolId]);
    state.debounceTimers[toolId] = window.setTimeout(() => {
      if (TOOLS[toolId]) TOOLS[toolId].run();
    }, 200);
  }

  function runNow(toolId) {
    const id = toolId || state.activeTool;
    window.clearTimeout(state.debounceTimers[id]);
    if (TOOLS[id]) TOOLS[id].run();
  }

  function closeMobileSidebar() {
    $('sidebar').classList.remove('is-open');
    $('sidebar-backdrop').hidden = true;
    $('mobile-nav-toggle').setAttribute('aria-expanded', 'false');
  }

  function openMobileSidebar() {
    $('sidebar').classList.add('is-open');
    $('sidebar-backdrop').hidden = false;
    $('mobile-nav-toggle').setAttribute('aria-expanded', 'true');
  }

  function switchTool(toolId, shouldRun) {
    if (!TOOLS[toolId]) toolId = 'inspect';
    state.activeTool = toolId;
    showError('');

    const navBtns = document.querySelectorAll('#sidebar-nav .nav-item');
    for (const btn of navBtns) {
      btn.classList.toggle('is-active', btn.dataset.tool === toolId);
    }

    const views = document.querySelectorAll('.tool-view');
    for (const view of views) {
      view.hidden = view.dataset.view !== toolId;
    }

    const tool = TOOLS[toolId];
    $('active-tool-title').textContent = tool.name;
    $('active-tool-desc').textContent = tool.desc;

    if (window.location.hash !== `#${toolId}`) {
      history.replaceState(null, '', `#${toolId}`);
    }

    closeMobileSidebar();

    if (shouldRun) {
      runNow(toolId);
    }

    const focusTarget = tool.focusId ? $(tool.focusId) : null;
    if (focusTarget && !focusTarget.closest('[hidden]')) {
      focusTarget.focus();
    }
  }

  /* ---------- Theme ---------- */

  function initTheme() {
    let saved = null;
    try {
      saved = localStorage.getItem('devpad-theme');
    } catch (_) {
      saved = null;
    }
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.setAttribute('data-theme', saved);
    }
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute('data-theme');
    const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    const effective = cur || (prefersDark ? 'dark' : 'light');
    const next = effective === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try {
      localStorage.setItem('devpad-theme', next);
    } catch (_) {
      // Ignore storage failures
    }
  }

  /* ---------- Command Palette (Cmd+K / Ctrl+K) ---------- */

  function fuzzyMatch(query, tool) {
    if (!query) return { match: true, score: 0 };
    const q = query.toLowerCase().trim();
    const hay = `${tool.name} ${tool.category} ${tool.keywords}`.toLowerCase();

    if (tool.name.toLowerCase().startsWith(q)) return { match: true, score: 100 };
    if (tool.name.toLowerCase().includes(q)) return { match: true, score: 80 };
    if (hay.includes(q)) return { match: true, score: 60 };

    // Character-by-character subsequence match on tool name + keywords
    let qi = 0;
    for (let i = 0; i < hay.length && qi < q.length; i++) {
      if (hay[i] === q[qi]) qi++;
    }
    if (qi === q.length) return { match: true, score: 20 };
    return { match: false, score: 0 };
  }

  function renderPaletteList(query) {
    const list = $('palette-list');
    clearNode(list);

    const scored = [];
    for (const tool of TOOL_LIST) {
      const res = fuzzyMatch(query, tool);
      if (res.match) scored.push({ tool, score: res.score });
    }
    scored.sort((a, b) => b.score - a.score);

    state.paletteMatches = scored.map((s) => s.tool);
    state.paletteIndex = 0;

    if (state.paletteMatches.length === 0) {
      list.appendChild(el('li', { className: 'palette-empty', textContent: 'No matching tools found.' }));
      return;
    }

    state.paletteMatches.forEach((tool, idx) => {
      const item = el(
        'li',
        {
          className: `palette-item${idx === 0 ? ' is-selected' : ''}`,
          role: 'option',
          'aria-selected': idx === 0 ? 'true' : 'false',
          onMouseEnter: () => setPaletteSelection(idx),
          onClick: () => selectPaletteTool(tool.id)
        },
        el(
          'div',
          { className: 'palette-item-left' },
          el('span', { className: 'palette-item-name', textContent: tool.name })
        ),
        el('span', { className: 'palette-item-cat', textContent: tool.category })
      );
      list.appendChild(item);
    });
  }

  function setPaletteSelection(idx) {
    const items = $('palette-list').querySelectorAll('.palette-item');
    if (items.length === 0) return;
    const clamped = ((idx % items.length) + items.length) % items.length;
    state.paletteIndex = clamped;
    items.forEach((node, i) => {
      const selected = i === clamped;
      node.classList.toggle('is-selected', selected);
      node.setAttribute('aria-selected', selected ? 'true' : 'false');
      if (selected) node.scrollIntoView({ block: 'nearest' });
    });
  }

  function selectPaletteTool(toolId) {
    closePalette();
    switchTool(toolId, false);
  }

  function openPalette() {
    state.paletteOpen = true;
    $('palette-overlay').hidden = false;
    $('palette-input').value = '';
    renderPaletteList('');
    $('palette-input').focus();
  }

  function closePalette() {
    state.paletteOpen = false;
    $('palette-overlay').hidden = true;
  }

  /* ---------- Sidebar Filter & Keyboard Nav ---------- */

  function filterSidebar(query) {
    const q = query.trim().toLowerCase();
    const groups = document.querySelectorAll('#sidebar-nav .nav-group');
    for (const group of groups) {
      const items = group.querySelectorAll('.nav-item');
      let visibleCount = 0;
      for (const item of items) {
        const tool = TOOLS[item.dataset.tool];
        const hay = tool ? `${tool.name} ${tool.keywords} ${tool.category}`.toLowerCase() : item.textContent.toLowerCase();
        const show = !q || hay.includes(q);
        item.hidden = !show;
        if (show) visibleCount++;
      }
      group.hidden = visibleCount === 0;
    }
  }

  /* ---------- Event Binding ---------- */

  function bindEvents() {
    // Platform shortcut labels
    const modLabel = IS_MAC ? '⌘' : 'Ctrl+';
    $('cmd-shortcut-kbd').textContent = `${modLabel}K`;
    $('footer-cmd-kbd').textContent = `${modLabel}K`;
    $('footer-run-kbd').textContent = `${modLabel}↵`;

    // Theme & mobile nav
    $('theme-toggle').addEventListener('click', toggleTheme);
    $('mobile-nav-toggle').addEventListener('click', () => {
      if ($('sidebar').classList.contains('is-open')) closeMobileSidebar();
      else openMobileSidebar();
    });
    $('sidebar-backdrop').addEventListener('click', closeMobileSidebar);
    $('brand-link').addEventListener('click', (e) => {
      e.preventDefault();
      switchTool('inspect', false);
    });

    // Sidebar navigation + keyboard arrows
    $('sidebar-nav').addEventListener('click', (e) => {
      const btn = e.target.closest('.nav-item');
      if (btn && btn.dataset.tool) {
        switchTool(btn.dataset.tool, false);
      }
    });

    $('sidebar-nav').addEventListener('keydown', (e) => {
      const current = e.target.closest('.nav-item');
      if (!current) return;
      const visible = Array.from(document.querySelectorAll('#sidebar-nav .nav-item')).filter((b) => !b.hidden);
      const idx = visible.indexOf(current);
      if (idx === -1) return;

      if (e.key === 'ArrowDown') {
        e.preventDefault();
        visible[(idx + 1) % visible.length].focus();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        visible[(idx - 1 + visible.length) % visible.length].focus();
      } else if (e.key === 'Home') {
        e.preventDefault();
        visible[0].focus();
      } else if (e.key === 'End') {
        e.preventDefault();
        visible[visible.length - 1].focus();
      }
    });

    $('sidebar-filter').addEventListener('input', (e) => filterSidebar(e.target.value));

    // Top tool action buttons
    $('btn-sample').addEventListener('click', () => {
      const tool = TOOLS[state.activeTool];
      if (!tool) return;
      tool.loadSample();
      runNow(tool.id);
    });
    $('btn-clear').addEventListener('click', () => {
      const tool = TOOLS[state.activeTool];
      if (!tool) return;
      showError('');
      tool.clear();
    });
    $('btn-run').addEventListener('click', () => runNow(state.activeTool));
    $('btn-copy-output').addEventListener('click', (e) => {
      copyText(state.lastCopyText[state.activeTool] || '', e.currentTarget);
    });

    // Command palette
    $('cmd-trigger').addEventListener('click', openPalette);
    $('palette-overlay').addEventListener('click', (e) => {
      if (e.target === $('palette-overlay')) closePalette();
    });
    $('palette-input').addEventListener('input', (e) => renderPaletteList(e.target.value));
    $('palette-input').addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        setPaletteSelection(state.paletteIndex + 1);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setPaletteSelection(state.paletteIndex - 1);
      } else if (e.key === 'Enter') {
        e.preventDefault();
        const chosen = state.paletteMatches[state.paletteIndex];
        if (chosen) selectPaletteTool(chosen.id);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        closePalette();
      }
    });

    // Global shortcuts
    document.addEventListener('keydown', (e) => {
      const mod = e.metaKey || e.ctrlKey;
      if (mod && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (state.paletteOpen) closePalette();
        else openPalette();
        return;
      }
      if (e.key === 'Escape') {
        if (state.paletteOpen) {
          e.preventDefault();
          closePalette();
        } else if ($('sidebar').classList.contains('is-open')) {
          closeMobileSidebar();
        }
        return;
      }
      if (mod && e.key === 'Enter' && !state.paletteOpen) {
        e.preventDefault();
        runNow(state.activeTool);
      }
    });

    // 1. Inspect quick sample chips
    $('inspect-input').addEventListener('input', () => scheduleRun('inspect'));
    $('inspect-quick-chips').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-inspect-sample]');
      if (!btn) return;
      const sample = INSPECT_SAMPLES[btn.dataset.inspectSample];
      if (sample) {
        $('inspect-input').value = sample;
        runNow('inspect');
      }
    });

    // 2. JWT
    for (const id of ['jwt-token', 'jwt-secret', 'jwt-pubkey']) {
      $(id).addEventListener('input', () => scheduleRun('jwt'));
    }

    // 3. Cert
    $('cert-pem').addEventListener('input', () => scheduleRun('cert'));

    // 4. Hash
    for (const id of ['hash-input', 'hash-key', 'hash-compare']) {
      $(id).addEventListener('input', () => scheduleRun('hash'));
    }

    // 5. JSON
    $('json-input').addEventListener('input', () => scheduleRun('json'));
    $('json-sort-keys').addEventListener('change', () => runNow('json'));
    $('json-query').addEventListener('input', () => {
      if ($('json-query').value.trim() && state.jsonMode !== 'query') {
        setJsonMode('query');
      }
      scheduleRun('json');
    });
    $('json-mode-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-json-mode]');
      if (!btn) return;
      setJsonMode(btn.dataset.jsonMode);
      runNow('json');
    });

    // 6. Diff
    $('diff-left').addEventListener('input', () => scheduleRun('diff'));
    $('diff-right').addEventListener('input', () => scheduleRun('diff'));
    $('diff-mode-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-diff-mode]');
      if (!btn) return;
      setDiffMode(btn.dataset.diffMode);
      runNow('diff');
    });
    $('diff-swap').addEventListener('click', () => {
      const l = $('diff-left').value;
      $('diff-left').value = $('diff-right').value;
      $('diff-right').value = l;
      runNow('diff');
    });

    // 7. Convert
    $('convert-input').addEventListener('input', () => scheduleRun('convert'));
    $('convert-from').addEventListener('change', () => runNow('convert'));
    $('convert-to-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-convert-to]');
      if (!btn) return;
      setConvertTo(btn.dataset.convertTo);
      runNow('convert');
    });
    $('convert-swap').addEventListener('click', () => {
      const out = state.lastCopyText.convert;
      if (!out) return;
      $('convert-from').value = state.convertTo;
      $('convert-input').value = out;
      runNow('convert');
    });

    // 8. Cron
    for (const id of ['cron-expr', 'cron-tz', 'cron-count']) {
      $(id).addEventListener('input', () => scheduleRun('cron'));
    }
    $('cron-presets').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-cron]');
      if (!btn) return;
      $('cron-expr').value = btn.dataset.cron;
      runNow('cron');
    });

    // 9. Time
    $('time-input').addEventListener('input', () => scheduleRun('time'));
    $('time-tz').addEventListener('input', () => scheduleRun('time'));
    $('time-now-btn').addEventListener('click', () => {
      $('time-input').value = 'now';
      runNow('time');
    });

    // 10. Regex
    for (const id of ['regex-pattern', 'regex-replace', 'regex-input']) {
      $(id).addEventListener('input', () => scheduleRun('regex'));
    }
    $('regex-replace-mode').addEventListener('change', () => runNow('regex'));

    // 11. Codec
    $('codec-input').addEventListener('input', () => scheduleRun('codec'));
    $('codec-kind-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-codec]');
      if (!btn) return;
      setCodecKind(btn.dataset.codec);
      runNow('codec');
    });
    $('codec-op-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-codec-op]');
      if (!btn) return;
      setCodecOp(btn.dataset.codecOp);
      runNow('codec');
    });
    $('codec-swap').addEventListener('click', () => {
      const out = state.lastCopyText.codec;
      if (!out) return;
      $('codec-input').value = out;
      setCodecOp(state.codecOp === 'encode' ? 'decode' : 'encode');
      runNow('codec');
    });

    // 12. URL
    $('url-input').addEventListener('input', () => scheduleRun('url'));

    // 13. UUID & ULID
    $('id-op-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-id-op]');
      if (!btn) return;
      setIdOp(btn.dataset.idOp);
      runNow('id');
    });
    $('id-kind-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-id-kind]');
      if (!btn) return;
      setIdKind(btn.dataset.idKind);
      runNow('id');
    });
    $('id-count').addEventListener('input', () => scheduleRun('id'));
    $('id-regen-btn').addEventListener('click', () => runNow('id'));
    $('id-input').addEventListener('input', () => scheduleRun('id'));

    // 14. CIDR
    $('cidr-input').addEventListener('input', () => scheduleRun('cidr'));
    $('cidr-contains').addEventListener('input', () => scheduleRun('cidr'));

    // 15. Text & Case
    $('text-input').addEventListener('input', () => scheduleRun('text'));
    $('text-ops-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-text-op]');
      if (!btn) return;
      setTextOp(btn.dataset.textOp);
      runNow('text');
    });

    // 16. Chmod & HTTP Ref
    $('ref-kind-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-ref-kind]');
      if (!btn) return;
      setRefKind(btn.dataset.refKind);
      runNow('ref');
    });
    $('ref-chmod-input').addEventListener('input', () => {
      syncChmodCheckboxesFromOctal($('ref-chmod-input').value);
      scheduleRun('ref');
    });
    $('chmod-matrix').addEventListener('change', (e) => {
      if (!e.target.matches('input[data-chmod-bit]')) return;
      $('ref-chmod-input').value = computeOctalFromCheckboxes();
      runNow('ref');
    });
    $('ref-http-input').addEventListener('input', () => scheduleRun('ref'));

    // 17. MCP & Tool-Call Inspector
    $('mcp-input').addEventListener('input', () => scheduleRun('mcp'));

    // 18. SSE Stream Decoder
    $('sse-input').addEventListener('input', () => scheduleRun('sse'));

    // 19. LLM Token & Cost Estimator
    $('tokens-input').addEventListener('input', () => scheduleRun('tokens'));
    $('tokens-model').addEventListener('input', () => scheduleRun('tokens'));

    // 20. Secret & PII Redactor
    $('redact-input').addEventListener('input', () => scheduleRun('redact'));
    $('redact-style-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-redact-style]');
      if (!btn) return;
      setRedactStyle(btn.dataset.redactStyle);
      runNow('redact');
    });
    $('redact-keep-emails').addEventListener('change', () => runNow('redact'));
    $('redact-keep-ips').addEventListener('change', () => runNow('redact'));

    // 21. Keypair & Secret Gen
    $('keygen-kind-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-keygen-kind]');
      if (!btn) return;
      setKeygenKind(btn.dataset.keygenKind);
      runNow('keygen');
    });
    $('keygen-regen-btn').addEventListener('click', () => runNow('keygen'));
    for (const id of ['keygen-prefix', 'keygen-length', 'keygen-count']) {
      $(id).addEventListener('input', () => scheduleRun('keygen'));
    }

    // 22. JSON -> Go / TS / Schema
    $('struct-input').addEventListener('input', () => scheduleRun('struct'));
    $('struct-name').addEventListener('input', () => scheduleRun('struct'));
    $('struct-target-group').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-struct-target]');
      if (!btn) return;
      setStructTarget(btn.dataset.structTarget);
      runNow('struct');
    });

    // Local Snippet History
    if ($('history-clear-btn')) {
      $('history-clear-btn').addEventListener('click', clearHistory);
    }
  }

  function init() {
    initTheme();
    renderHistory();
    initWasmRuntimeUI();
    bindEvents();

    // Default local timezone hint for Cron & Time
    const localTz = (Intl.DateTimeFormat && Intl.DateTimeFormat().resolvedOptions().timeZone) || 'UTC';
    if (!$('cron-tz').value) $('cron-tz').value = localTz;
    if (!$('time-tz').value) $('time-tz').value = localTz;

    const hashTool = window.location.hash ? window.location.hash.slice(1) : 'inspect';
    switchTool(TOOLS[hashTool] ? hashTool : 'inspect', false);

    window.addEventListener('hashchange', () => {
      const target = window.location.hash ? window.location.hash.slice(1) : 'inspect';
      if (TOOLS[target] && target !== state.activeTool) {
        switchTool(target, false);
      }
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
