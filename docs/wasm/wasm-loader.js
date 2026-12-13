(function () {
  'use strict';

  function setStatusPill(text, title) {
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

  function showLoadError(message) {
    const errBox = document.getElementById('tool-error');
    if (errBox) {
      errBox.textContent = `Unable to initialize browser WASM engine: ${message}`;
      errBox.hidden = false;
    }
  }

  function reportFailure(err) {
    const message = err && err.message ? String(err.message) : String(err || 'Unknown WASM load error');
    window.__DEVPAD_WASM_ERROR__ = message;
    setStatusPill('WASM load failed', message);
    showLoadError(message);
    try {
      window.dispatchEvent(new CustomEvent('devpad:wasm-error', { detail: message }));
    } catch (_) {
      // Ignore event dispatch failures in restricted contexts
    }
  }

  async function instantiateWasm(importObject) {
    const response = await fetch('devpad.wasm');
    if (!response.ok) {
      throw new Error(`Failed to fetch devpad.wasm (HTTP ${response.status})`);
    }

    const contentType = (response.headers.get('Content-Type') || '')
      .split(';')[0]
      .trim()
      .toLowerCase();

    if (typeof WebAssembly.instantiateStreaming === 'function' && contentType === 'application/wasm') {
      const fallbackResponse = response.clone();
      try {
        return await WebAssembly.instantiateStreaming(response, importObject);
      } catch (_) {
        const bytes = await fallbackResponse.arrayBuffer();
        return await WebAssembly.instantiate(bytes, importObject);
      }
    }

    const bytes = await response.arrayBuffer();
    return await WebAssembly.instantiate(bytes, importObject);
  }

  async function bootWasm() {
    if (window.__DEVPAD_WASM_READY__ && typeof window.__DEVPAD_WASM_CALL__ === 'function') {
      return;
    }

    setStatusPill(
      'Loading WASM engine...',
      'Initializing Go WebAssembly engine locally in your browser'
    );

    if (typeof WebAssembly !== 'object' || typeof WebAssembly.instantiate !== 'function') {
      reportFailure('WebAssembly is not supported in this browser.');
      return;
    }
    if (typeof window.Go !== 'function') {
      reportFailure('Go wasm_exec.js runtime helper failed to load.');
      return;
    }

    try {
      const go = new window.Go();
      const result = await instantiateWasm(go.importObject);
      go.run(result.instance).catch((err) => {
        reportFailure(err);
      });
    } catch (err) {
      reportFailure(err);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootWasm, { once: true });
  } else {
    bootWasm();
  }
})();
