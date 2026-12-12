// Status panel: fills the placeholder values from /api/stats.
// No framework, no build step — this is what the origin ships.

const fmtBytes = (n) => {
  if (!Number.isFinite(n)) return '—';
  if (n >= 1 << 30) return (n / (1 << 30)).toFixed(1) + ' GB';
  if (n >= 1 << 20) return (n / (1 << 20)).toFixed(1) + ' MB';
  if (n >= 1 << 10) return (n / (1 << 10)).toFixed(1) + ' KB';
  return n + ' B';
};

const fmtUptime = (s) => {
  if (!Number.isFinite(s)) return '—';
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  return `${m}m`;
};

const set = (id, text) => {
  const el = document.getElementById(id);
  if (el) el.textContent = text;
};

async function refresh() {
  try {
    const res = await fetch('/api/stats', { cache: 'no-store' });
    if (!res.ok) return;
    const s = await res.json();
    set('st-objects', String(s.objects ?? '—'));
    set('st-bytes', fmtBytes(s.catalog_bytes));
    set('st-requests', String(s.requests ?? '—'));
    set('st-uptime', fmtUptime(s.uptime_s));
  } catch {
    /* origin unreachable: leave the placeholders in place */
  }
}

refresh();
setInterval(refresh, 15000);
