// jita: confirmations, live updates, and countdowns. The pages work without
// this script; it only makes them nicer.
(() => {
  'use strict';

  // Confirmation dialogs. Buttons with data-dialog open a prepared <dialog>
  // instead of submitting; without script they submit and the server asks
  // for confirmation on its own page.
  document.addEventListener('click', (e) => {
    const opener = e.target.closest('[data-dialog]');
    if (opener) {
      const dialog = document.getElementById(opener.dataset.dialog);
      if (dialog && typeof dialog.showModal === 'function') {
        e.preventDefault();
        const form = dialog.querySelector('form');
        if (form) form.reset();
        syncAck(dialog);
        dialog.showModal();
        const first = dialog.querySelector('textarea, [data-ack]');
        if (first) first.focus();
      }
      return;
    }
    const closer = e.target.closest('[data-close]');
    if (closer) {
      e.preventDefault();
      closer.closest('dialog').close();
    }
  });

  // Close a dialog when its backdrop is tapped.
  document.addEventListener('click', (e) => {
    if (e.target instanceof HTMLDialogElement && e.target.open) {
      const r = e.target.getBoundingClientRect();
      const inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
      if (!inside) e.target.close();
    }
  });

  // High-impact approvals stay disabled until the box is checked.
  function syncAck(root) {
    root.querySelectorAll('form').forEach((form) => {
      const box = form.querySelector('[data-ack]');
      const submit = form.querySelector('[data-ack-submit]');
      if (box && submit) submit.disabled = !box.checked;
    });
  }
  document.addEventListener('change', (e) => {
    if (e.target.matches('[data-ack]')) syncAck(e.target.form.parentNode);
  });
  syncAck(document);

  // Prevent double submits and show progress.
  document.addEventListener('submit', (e) => {
    const form = e.target;
    if (form.dataset.submitting) {
      e.preventDefault();
      return;
    }
    form.dataset.submitting = '1';
    const button = form.querySelector('[data-busy]');
    if (button) {
      setTimeout(() => {
        button.disabled = true;
        button.textContent = button.dataset.busy;
      }, 0);
    }
  });

  // Relative times and countdowns.
  function formatAgo(ms) {
    const m = Math.floor(ms / 60000);
    if (m < 1) return 'just now';
    if (m < 60) return m + 'm ago';
    const h = Math.floor(m / 60);
    if (h < 48) return h + 'h ago';
    return Math.floor(h / 24) + 'd ago';
  }
  function formatLeft(ms) {
    if (ms <= 0) return 'ending';
    const s = Math.floor(ms / 1000);
    if (s < 60) return s + 's left';
    const m = Math.floor(s / 60);
    if (m < 10) return m + 'm ' + String(s % 60).padStart(2, '0') + 's left';
    if (m < 60) return m + 'm left';
    return Math.floor(m / 60) + 'h ' + (m % 60) + 'm left';
  }
  function tick() {
    const now = Date.now();
    document.querySelectorAll('[data-since]').forEach((el) => {
      const t = Date.parse(el.dataset.since);
      if (!Number.isNaN(t)) el.textContent = formatAgo(now - t);
    });
    document.querySelectorAll('[data-until]').forEach((el) => {
      const t = Date.parse(el.dataset.until);
      if (!Number.isNaN(t)) el.textContent = formatLeft(t - now);
    });
    document.querySelectorAll('progress[data-start][data-end]').forEach((el) => {
      const start = Date.parse(el.dataset.start);
      const end = Date.parse(el.dataset.end);
      if (end > start) el.value = Math.min(1, Math.max(0, (end - now) / (end - start)));
    });
  }
  tick();
  setInterval(tick, 1000);

  // Live updates: the server sends a bare "change" signal and the page
  // refetches itself, then swaps in the regions marked data-live.
  const live = document.getElementById('live');
  const status = document.getElementById('live-status');
  if (!live || !window.EventSource) return;

  // Screen readers hear only connectivity changes, not every refresh.
  const announce = document.getElementById('live-announce');
  let online = null;
  function setStatus(state, text) {
    if (!status) return;
    status.dataset.state = state;
    status.querySelector('.live-text').textContent = text;
    if (state === 'updating' || !announce) return;
    const nowOnline = state === 'live';
    if (online !== null && nowOnline !== online) {
      announce.textContent = nowOnline ? 'Live updates resumed.' : 'Live updates paused; reconnecting.';
    }
    online = nowOnline;
  }

  let timer = null;
  let deferred = false;
  let inflight = false;

  function busy() {
    if (document.querySelector('dialog[open]')) return true;
    const a = document.activeElement;
    return !!(a && live.contains(a) && a.matches('input, textarea, select'));
  }

  async function refresh() {
    if (busy()) {
      deferred = true;
      return;
    }
    if (inflight) {
      deferred = true;
      return;
    }
    inflight = true;
    setStatus('updating', 'Updating…');
    try {
      const res = await fetch(location.href, { credentials: 'same-origin', headers: { 'X-Jita-Live': '1' } });
      if (res.redirected || res.status === 401 || res.status === 403) {
        location.reload();
        return;
      }
      if (!res.ok) throw new Error(String(res.status));
      const doc = new DOMParser().parseFromString(await res.text(), 'text/html');
      document.querySelectorAll('[data-live][id]').forEach((el) => {
        const next = doc.getElementById(el.id);
        if (next) el.replaceChildren(...next.childNodes);
      });
      syncAck(document);
      tick();
      setStatus('live', 'Live');
    } catch (err) {
      setStatus('reconnecting', 'Offline');
    } finally {
      inflight = false;
      if (deferred && !busy()) {
        deferred = false;
        schedule();
      }
    }
  }

  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(refresh, 300);
  }

  document.addEventListener('close', () => {
    if (deferred) {
      deferred = false;
      schedule();
    }
  }, true);
  document.addEventListener('focusout', () => {
    if (deferred) setTimeout(() => { if (deferred && !busy()) { deferred = false; schedule(); } }, 0);
  });

  let es = null;
  function connect() {
    es = new EventSource('/events');
    let opened = false;
    es.addEventListener('open', () => {
      setStatus('live', 'Live');
      // Catch up on anything missed while disconnected.
      if (opened) schedule();
      opened = true;
    });
    es.addEventListener('change', schedule);
    es.addEventListener('signed-out', () => {
      es.close();
      location.reload();
    });
    es.addEventListener('error', () => {
      if (es.readyState === EventSource.CLOSED) {
        setStatus('reconnecting', 'Offline');
        setTimeout(connect, 10000);
      } else {
        setStatus('reconnecting', 'Reconnecting…');
      }
    });
  }
  connect();
  // Browsers drop streams in background tabs; refresh when coming back.
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') schedule();
  });
})();
