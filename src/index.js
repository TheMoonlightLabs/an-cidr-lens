const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
};

const IPV4_MAX = 0xffffffffn;
const IPV6_MAX = (1n << 128n) - 1n;

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS
    }
  });
}

function formatIPv4(num) {
  return [
    Number((num >> 24n) & 255n),
    Number((num >> 16n) & 255n),
    Number((num >> 8n) & 255n),
    Number(num & 255n)
  ].join('.');
}

function formatIPv4Binary(num) {
  return [
    Number((num >> 24n) & 255n).toString(2).padStart(8, '0'),
    Number((num >> 16n) & 255n).toString(2).padStart(8, '0'),
    Number((num >> 8n) & 255n).toString(2).padStart(8, '0'),
    Number(num & 255n).toString(2).padStart(8, '0')
  ].join('.');
}

function formatIPv6Full(num) {
  const parts = [];
  for (let i = 7; i >= 0; i--) {
    parts.push(((num >> BigInt(i * 16)) & 0xffffn).toString(16).padStart(4, '0'));
  }
  return parts.join(':');
}

function formatIPv6(num) {
  const groups = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(((num >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === '0') {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestLen = curLen;
        bestStart = curStart;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return groups.join(':');
  const left = groups.slice(0, bestStart).join(':');
  const right = groups.slice(bestStart + bestLen).join(':');
  return left + '::' + right;
}

function parseIPv4Address(addr) {
  const parts = addr.split('.');
  if (parts.length !== 4) return null;
  let val = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = (val << 8n) | BigInt(n);
  }
  return val;
}

function parseIPv6Address(addr) {
  const lower = addr.toLowerCase();
  if (!/^[0-9a-f:]+$/.test(lower)) return null;
  const halves = lower.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && left.length + right.length >= 8) return null;
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    val = (val << 16n) | BigInt(parseInt(g, 16));
  }
  return val;
}

function classifyIPv4(net) {
  const first = Number((net >> 24n) & 255n);
  const second = Number((net >> 16n) & 255n);
  if (first === 10) return 'Private (RFC 1918)';
  if (first === 172 && second >= 16 && second <= 31) return 'Private (RFC 1918)';
  if (first === 192 && second === 168) return 'Private (RFC 1918)';
  if (first === 100 && second >= 64 && second <= 127) return 'Shared / CGNAT (RFC 6598)';
  if (first === 127) return 'Loopback (RFC 1122)';
  if (first === 169 && second === 254) return 'Link-Local (RFC 3927)';
  if (first === 0) return 'Current Network (RFC 1122)';
  if (first >= 224 && first <= 239) return 'Multicast (RFC 5771)';
  if (first >= 240) return 'Reserved / Future Use';
  if (first === 192 && second === 0 && Number((net >> 8n) & 255n) === 2) return 'Documentation (TEST-NET-1)';
  if (first === 198 && second === 51 && Number((net >> 8n) & 255n) === 100) return 'Documentation (TEST-NET-2)';
  if (first === 203 && second === 0 && Number((net >> 8n) & 255n) === 113) return 'Documentation (TEST-NET-3)';
  return 'Global Unicast (Public)';
}

function classifyIPv6(net) {
  if (net === 0n) return 'Unspecified (::/128)';
  if (net === 1n) return 'Loopback (::1/128)';
  const top16 = Number((net >> 112n) & 0xffffn);
  const top8 = top16 >> 8;
  if (top8 === 0xff) return 'Multicast (ff00::/8)';
  if ((top16 & 0xffc0) === 0xfe80) return 'Link-Local Unicast (fe80::/10)';
  if ((top8 & 0xfe) === 0xfc) return 'Unique Local / Private (fc00::/7)';
  if ((net >> 96n) === 0x20010db8n) return 'Documentation (2001:db8::/32)';
  if ((top16 & 0xe000) === 0x2000) return 'Global Unicast (2000::/3)';
  return 'Reserved / Special-Purpose';
}

function parseCIDR(input) {
  const raw = String(input || '').trim();
  if (!raw) throw new Error('CIDR input is required.');
  const parts = raw.split('/');
  if (parts.length > 2) throw new Error('Invalid CIDR format.');
  const addrStr = parts[0].trim();
  const isV6 = addrStr.includes(':');

  if (!isV6) {
    const ip = parseIPv4Address(addrStr);
    if (ip === null) throw new Error('Invalid IPv4 address: ' + addrStr);
    const prefix = parts.length === 2 ? Number(parts[1]) : 32;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
      throw new Error('IPv4 prefix must be an integer between 0 and 32.');
    }
    const hostBits = 32 - prefix;
    const mask = prefix === 0 ? 0n : IPV4_MAX ^ ((1n << BigInt(hostBits)) - 1n);
    const wildcard = IPV4_MAX ^ mask;
    const network = ip & mask;
    const broadcast = network | wildcard;
    const total = 1n << BigInt(hostBits);
    let usableCount = total;
    let firstUsable = network;
    let lastUsable = broadcast;
    if (prefix <= 30) {
      usableCount = total - 2n;
      firstUsable = network + 1n;
      lastUsable = broadcast - 1n;
    }
    return {
      version: 4,
      input: raw,
      canonical: formatIPv4(network) + '/' + prefix,
      ip,
      prefix,
      mask,
      wildcard,
      network,
      end: broadcast,
      total,
      usableCount,
      firstUsable,
      lastUsable,
      isAligned: ip === network,
      scope: classifyIPv4(network)
    };
  }

  const ip = parseIPv6Address(addrStr);
  if (ip === null) throw new Error('Invalid IPv6 address: ' + addrStr);
  const prefix = parts.length === 2 ? Number(parts[1]) : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
    throw new Error('IPv6 prefix must be an integer between 0 and 128.');
  }
  const hostBits = 128 - prefix;
  const mask = prefix === 0 ? 0n : IPV6_MAX ^ ((1n << BigInt(hostBits)) - 1n);
  const wildcard = IPV6_MAX ^ mask;
  const network = ip & mask;
  const end = network | wildcard;
  const total = 1n << BigInt(hostBits);
  return {
    version: 6,
    input: raw,
    canonical: formatIPv6(network) + '/' + prefix,
    ip,
    prefix,
    mask,
    wildcard,
    network,
    end,
    total,
    usableCount: total,
    firstUsable: network,
    lastUsable: end,
    isAligned: ip === network,
    scope: classifyIPv6(network)
  };
}

function serializeInspect(c) {
  if (c.version === 4) {
    return {
      version: 4,
      input: c.input,
      canonical: c.canonical,
      isAligned: c.isAligned,
      scope: c.scope,
      prefix: c.prefix,
      network: formatIPv4(c.network),
      broadcast: formatIPv4(c.end),
      firstUsable: formatIPv4(c.firstUsable),
      lastUsable: formatIPv4(c.lastUsable),
      netmask: formatIPv4(c.mask),
      wildcard: formatIPv4(c.wildcard),
      totalAddresses: c.total.toString(),
      usableHosts: c.usableCount.toString(),
      binaryNetwork: formatIPv4Binary(c.network),
      binaryMask: formatIPv4Binary(c.mask)
    };
  }
  return {
    version: 6,
    input: c.input,
    canonical: c.canonical,
    isAligned: c.isAligned,
    scope: c.scope,
    prefix: c.prefix,
    network: formatIPv6(c.network),
    endAddress: formatIPv6(c.end),
    expandedNetwork: formatIPv6Full(c.network),
    expandedEnd: formatIPv6Full(c.end),
    firstUsable: formatIPv6(c.firstUsable),
    lastUsable: formatIPv6(c.lastUsable),
    totalAddresses: c.total.toString(),
    usableHosts: c.usableCount.toString()
  };
}

function handleSplit(cidrStr, targetPrefix) {
  const base = parseCIDR(cidrStr);
  const maxPrefix = base.version === 4 ? 32 : 128;
  const newPrefix = Number(targetPrefix);
  if (!Number.isInteger(newPrefix) || newPrefix <= base.prefix || newPrefix > maxPrefix) {
    throw new Error('New prefix must be greater than /' + base.prefix + ' and at most /' + maxPrefix + '.');
  }
  const diff = newPrefix - base.prefix;
  if (diff > 8) {
    throw new Error('Split limited to 256 subnets (max +8 prefix bits) per request.');
  }
  const count = 1 << diff;
  const step = 1n << BigInt(maxPrefix - newPrefix);
  const subnets = [];
  for (let i = 0; i < count; i++) {
    const net = base.network + step * BigInt(i);
    const end = net + step - 1n;
    const fmt = base.version === 4 ? formatIPv4 : formatIPv6;
    subnets.push({
      index: i + 1,
      cidr: fmt(net) + '/' + newPrefix,
      network: fmt(net),
      end: fmt(end),
      size: step.toString()
    });
  }
  return {
    version: base.version,
    parent: base.canonical,
    newPrefix,
    count,
    subnets
  };
}

function handleOverlap(rawList, probeIp) {
  const tokens = String(rawList || '')
    .split(/[\n,;]+/)
    .map(s => s.trim())
    .filter(Boolean);
  if (tokens.length === 0) throw new Error('Provide at least one CIDR block.');
  if (tokens.length > 64) throw new Error('Maximum 64 CIDR blocks per check.');

  const parsed = tokens.map((t, idx) => ({ idx, ...parseCIDR(t) }));
  const overlaps = [];

  for (let i = 0; i < parsed.length; i++) {
    for (let j = i + 1; j < parsed.length; j++) {
      const a = parsed[i];
      const b = parsed[j];
      if (a.version !== b.version) continue;
      if (a.network <= b.end && b.network <= a.end) {
        let relation = 'overlaps';
        if (a.network === b.network && a.end === b.end) relation = 'identical';
        else if (a.network <= b.network && a.end >= b.end) relation = 'contains';
        else if (b.network <= a.network && b.end >= a.end) relation = 'contained-by';
        overlaps.push({
          a: a.canonical,
          b: b.canonical,
          relation
        });
      }
    }
  }

  let probeResult = null;
  if (probeIp && String(probeIp).trim()) {
    const p = parseCIDR(String(probeIp).trim());
    const matches = parsed
      .filter(c => c.version === p.version && c.network <= p.ip && p.ip <= c.end)
      .map(c => c.canonical);
    probeResult = {
      probe: p.version === 4 ? formatIPv4(p.ip) : formatIPv6(p.ip),
      version: p.version,
      matched: matches.length > 0,
      matches
    };
  }

  return {
    checkedCount: parsed.length,
    blocks: parsed.map(c => ({ input: c.input, canonical: c.canonical, version: c.version, scope: c.scope })),
    overlapCount: overlaps.length,
    overlaps,
    probeResult
  };
}

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CIDR Lens — IPv4 &amp; IPv6 Subnet Inspector</title>
<style>
  :root {
    --bg: #0b1020;
    --surface: #121931;
    --surface-2: #182242;
    --border: #26335c;
    --text: #e8edf8;
    --muted: #93a2c7;
    --accent: #38bdf8;
    --accent-2: #818cf8;
    --ok: #34d399;
    --warn: #fbbf24;
    --err: #f87171;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef2f9;
      --border: #d5deed;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --accent-2: #4f46e5;
      --ok: #059669;
      --warn: #d97706;
      --err: #dc2626;
    }
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; max-width: 100%; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.5; }
  .wrap { width: 100%; max-width: 960px; margin: 0 auto; padding: 20px 16px 48px; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 20px; }
  .brand { display: flex; align-items: center; gap: 10px; }
  .logo { width: 34px; height: 34px; border-radius: 9px; background: linear-gradient(135deg, var(--accent), var(--accent-2)); display: grid; place-items: center; color: #fff; font-weight: 800; font-family: var(--mono); font-size: 14px; flex-shrink: 0; }
  h1 { margin: 0; font-size: 1.25rem; letter-spacing: -0.02em; }
  .sub { margin: 2px 0 0; color: var(--muted); font-size: 0.88rem; }
  .badge { font-family: var(--mono); font-size: 0.75rem; padding: 4px 9px; border-radius: 999px; border: 1px solid var(--border); background: var(--surface); color: var(--accent); }
  .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
  .tab { border: 1px solid var(--border); background: var(--surface); color: var(--muted); padding: 8px 14px; border-radius: 8px; cursor: pointer; font-weight: 600; font-size: 0.9rem; }
  .tab.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin-bottom: 16px; }
  label { display: block; font-size: 0.82rem; font-weight: 600; color: var(--muted); margin-bottom: 6px; }
  input, textarea { width: 100%; max-width: 100%; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-2); color: var(--text); font-family: var(--mono); font-size: 0.92rem; }
  textarea { min-height: 108px; resize: vertical; }
  .row { display: grid; grid-template-columns: 1fr; gap: 12px; }
  @media (min-width: 640px) { .row.two { grid-template-columns: 2fr 1fr; } }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; align-items: center; }
  button.primary { background: var(--accent); color: #fff; border: none; padding: 10px 16px; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 0.9rem; }
  button.ghost { background: transparent; color: var(--muted); border: 1px solid var(--border); padding: 7px 11px; border-radius: 8px; cursor: pointer; font-family: var(--mono); font-size: 0.78rem; }
  button.ghost:hover { color: var(--text); border-color: var(--accent); }
  .panel { display: none; }
  .panel.active { display: block; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; }
  .kv { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; min-width: 0; }
  .kv .k { font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin-bottom: 4px; }
  .kv .v { font-family: var(--mono); font-size: 0.88rem; word-break: break-all; }
  .msg { padding: 10px 12px; border-radius: 8px; font-size: 0.88rem; margin-bottom: 12px; }
  .msg.err { background: rgba(248, 113, 113, 0.14); border: 1px solid var(--err); color: var(--err); }
  .msg.ok { background: rgba(52, 211, 153, 0.14); border: 1px solid var(--ok); color: var(--ok); }
  .msg.warn { background: rgba(251, 191, 36, 0.14); border: 1px solid var(--warn); color: var(--warn); }
  .table-wrap { width: 100%; overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 0.82rem; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); word-break: break-all; }
  th { color: var(--muted); font-weight: 600; }
  footer { margin-top: 24px; color: var(--muted); font-size: 0.8rem; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">/24</div>
      <div>
        <h1>CIDR Lens</h1>
        <p class="sub">IPv4 &amp; IPv6 subnet inspector, splitter, and VPC overlap detector</p>
      </div>
    </div>
    <span class="badge">Edge BigInt Engine</span>
  </header>

  <div class="tabs" role="tablist">
    <button class="tab active" data-tab="inspect" type="button">Inspect CIDR</button>
    <button class="tab" data-tab="split" type="button">Split Subnets</button>
    <button class="tab" data-tab="overlap" type="button">Overlap &amp; Match</button>
  </div>

  <section id="panel-inspect" class="panel active">
    <div class="card">
      <label for="inspect-input">IPv4 or IPv6 CIDR</label>
      <input id="inspect-input" value="10.42.16.5/20" placeholder="e.g. 10.42.16.5/20 or 2001:db8:abcd::/48">
      <div class="actions">
        <button id="btn-inspect" class="primary" type="button">Inspect</button>
        <button class="ghost preset-inspect" data-val="10.42.16.5/20" type="button">10.42.16.5/20</button>
        <button class="ghost preset-inspect" data-val="100.64.0.0/10" type="button">CGNAT /10</button>
        <button class="ghost preset-inspect" data-val="2001:db8:abcd::1/48" type="button">IPv6 /48</button>
      </div>
    </div>
    <div id="inspect-out"></div>
  </section>

  <section id="panel-split" class="panel">
    <div class="card">
      <div class="row two">
        <div>
          <label for="split-cidr">Parent CIDR</label>
          <input id="split-cidr" value="10.20.0.0/22" placeholder="e.g. 10.20.0.0/22">
        </div>
        <div>
          <label for="split-prefix">Target Prefix</label>
          <input id="split-prefix" type="number" value="24" min="1" max="128">
        </div>
      </div>
      <div class="actions">
        <button id="btn-split" class="primary" type="button">Split Subnets</button>
        <button class="ghost preset-split" data-cidr="10.20.0.0/22" data-prefix="24" type="button">/22 -> /24 (4x)</button>
        <button class="ghost preset-split" data-cidr="192.168.1.0/24" data-prefix="26" type="button">/24 -> /26 (4x)</button>
        <button class="ghost preset-split" data-cidr="2001:db8::/48" data-prefix="50" type="button">IPv6 /48 -> /50</button>
      </div>
    </div>
    <div id="split-out"></div>
  </section>

  <section id="panel-overlap" class="panel">
    <div class="card">
      <label for="overlap-list">CIDR Blocks (one per line or comma-separated)</label>
      <textarea id="overlap-list">10.0.0.0/16
10.0.12.0/24
10.1.0.0/16
172.16.0.0/20</textarea>
      <div style="margin-top:12px;">
        <label for="overlap-probe">Optional Probe IP (check membership)</label>
        <input id="overlap-probe" value="10.0.12.42" placeholder="e.g. 10.0.12.42">
      </div>
      <div class="actions">
        <button id="btn-overlap" class="primary" type="button">Analyze Overlaps</button>
      </div>
    </div>
    <div id="overlap-out"></div>
  </section>

  <footer>
    <span>API: POST /api/inspect, /api/split, /api/overlap &middot; GET /health</span>
    <span>Zero dependencies &middot; 128-bit BigInt</span>
  </footer>
</div>

<script>
  const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

  document.querySelectorAll('.tab').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById('panel-' + btn.dataset.tab).classList.add('active');
    });
  });

  async function postJson(url, body) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Request failed');
    return data;
  }

  async function runInspect() {
    const out = document.getElementById('inspect-out');
    const cidr = document.getElementById('inspect-input').value.trim();
    try {
      const d = await postJson('/api/inspect', { cidr });
      const items = [
        ['Canonical CIDR', d.canonical],
        ['IP Version', 'IPv' + d.version],
        ['Scope / RFC', d.scope],
        ['Network Address', d.network],
        [d.version === 4 ? 'Broadcast' : 'End Address', d.version === 4 ? d.broadcast : d.endAddress],
        ['First Usable', d.firstUsable],
        ['Last Usable', d.lastUsable],
        ['Total Addresses', d.totalAddresses],
        ['Usable Hosts', d.usableHosts]
      ];
      if (d.version === 4) {
        items.push(['Netmask', d.netmask], ['Wildcard Mask', d.wildcard], ['Binary Network', d.binaryNetwork], ['Binary Mask', d.binaryMask]);
      } else {
        items.push(['Expanded Network', d.expandedNetwork], ['Expanded End', d.expandedEnd]);
      }
      let banner = '';
      if (!d.isAligned) {
        banner = '<div class="msg warn">Host bits were set in input; normalized to canonical network ' + esc(d.canonical) + '.</div>';
      }
      out.innerHTML = banner + '<div class="card"><div class="grid">' + items.map(([k, v]) =>
        '<div class="kv"><div class="k">' + esc(k) + '</div><div class="v">' + esc(v) + '</div></div>'
      ).join('') + '</div></div>';
    } catch (e) {
      out.innerHTML = '<div class="msg err">' + esc(e.message) + '</div>';
    }
  }

  async function runSplit() {
    const out = document.getElementById('split-out');
    const cidr = document.getElementById('split-cidr').value.trim();
    const targetPrefix = Number(document.getElementById('split-prefix').value);
    try {
      const d = await postJson('/api/split', { cidr, targetPrefix });
      out.innerHTML = '<div class="msg ok">Split ' + esc(d.parent) + ' into ' + esc(d.count) + ' subnets (/' + esc(d.newPrefix) + ').</div>' +
        '<div class="card"><div class="table-wrap"><table><thead><tr><th>#</th><th>CIDR</th><th>Start</th><th>End</th><th>Size</th></tr></thead><tbody>' +
        d.subnets.map(s => '<tr><td>' + s.index + '</td><td>' + esc(s.cidr) + '</td><td>' + esc(s.network) + '</td><td>' + esc(s.end) + '</td><td>' + esc(s.size) + '</td></tr>').join('') +
        '</tbody></table></div></div>';
    } catch (e) {
      out.innerHTML = '<div class="msg err">' + esc(e.message) + '</div>';
    }
  }

  async function runOverlap() {
    const out = document.getElementById('overlap-out');
    const cidrs = document.getElementById('overlap-list').value;
    const probeIp = document.getElementById('overlap-probe').value.trim();
    try {
      const d = await postJson('/api/overlap', { cidrs, probeIp });
      let html = '';
      if (d.overlapCount === 0) {
        html += '<div class="msg ok">No overlaps detected across ' + d.checkedCount + ' CIDR blocks.</div>';
      } else {
        html += '<div class="msg warn">Detected ' + d.overlapCount + ' overlapping CIDR pair(s).</div>';
        html += '<div class="card"><div class="table-wrap"><table><thead><tr><th>Block A</th><th>Relation</th><th>Block B</th></tr></thead><tbody>' +
          d.overlaps.map(o => '<tr><td>' + esc(o.a) + '</td><td>' + esc(o.relation) + '</td><td>' + esc(o.b) + '</td></tr>').join('') +
          '</tbody></table></div></div>';
      }
      if (d.probeResult) {
        const p = d.probeResult;
        html += '<div class="msg ' + (p.matched ? 'ok' : 'warn') + '">Probe ' + esc(p.probe) + ': ' +
          (p.matched ? 'matched ' + esc(p.matches.join(', ')) : 'no matching CIDR blocks') + '</div>';
      }
      out.innerHTML = html;
    } catch (e) {
      out.innerHTML = '<div class="msg err">' + esc(e.message) + '</div>';
    }
  }

  document.getElementById('btn-inspect').addEventListener('click', runInspect);
  document.getElementById('btn-split').addEventListener('click', runSplit);
  document.getElementById('btn-overlap').addEventListener('click', runOverlap);

  document.querySelectorAll('.preset-inspect').forEach(b => {
    b.addEventListener('click', () => {
      document.getElementById('inspect-input').value = b.dataset.val;
      runInspect();
    });
  });
  document.querySelectorAll('.preset-split').forEach(b => {
    b.addEventListener('click', () => {
      document.getElementById('split-cidr').value = b.dataset.cidr;
      document.getElementById('split-prefix').value = b.dataset.prefix;
      runSplit();
    });
  });

  runInspect();
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }

    if (request.method === 'POST' && url.pathname.startsWith('/api/')) {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid JSON request body.' }, 400);
      }
      try {
        if (url.pathname === '/api/inspect') {
          const parsed = parseCIDR(body && body.cidr);
          return jsonResponse(serializeInspect(parsed));
        }
        if (url.pathname === '/api/split') {
          return jsonResponse(handleSplit(body && body.cidr, body && body.targetPrefix));
        }
        if (url.pathname === '/api/overlap') {
          return jsonResponse(handleOverlap(body && body.cidrs, body && body.probeIp));
        }
        return jsonResponse({ error: 'Unknown API endpoint.' }, 404);
      } catch (err) {
        return jsonResponse({ error: err && err.message ? err.message : 'Bad request.' }, 400);
      }
    }

    return jsonResponse({ error: 'Not found.' }, 404);
  }
};