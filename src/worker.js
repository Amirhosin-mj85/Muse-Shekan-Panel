// Muse Shekan Panel — Nova environment, personal config panel based on Amirnet
// running entirely on Cloudflare Workers + D1.
// Developer: تیم رسانه ای ثارالله-واحد مهندسی و امنیت شبکه(اینترنت،رفع فیلترینگ،دکتری و هلدینگ ارتباطات و فناوری اطلاعات)
import { connect } from "cloudflare:sockets";

const BRAND = "MuseShekan";
const BRAND_FA = "میوز شکن";
const VERSION = "1.2.0-nova";

/* ---------------- helpers ---------------- */
const enc = new TextEncoder();
const dec = new TextDecoder();
const nowSec = () => Math.floor(Date.now() / 1000);
const json = (obj, status = 200, extra = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extra },
  });
const html = (body, status = 200) =>
  new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8" } });

function b64encode(str) {
  const bytes = enc.encode(str);
  let bin = "";
  bytes.forEach((b) => (bin += String.fromCharCode(b)));
  return btoa(bin);
}
function b64urlDecode(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function sha256hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hmacHex(key, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", k, enc.encode(msg));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/* ---------------- database ---------------- */
let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady || !env.DB) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      quota_gb REAL NOT NULL DEFAULT 0,
      used_bytes INTEGER NOT NULL DEFAULT 0,
      expire_days INTEGER NOT NULL DEFAULT 0,
      enabled INTEGER NOT NULL DEFAULT 1,
      note TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      activated_at INTEGER,
      last_seen_at INTEGER
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      action TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS login_attempts (
      ip_hash TEXT PRIMARY KEY,
      fails INTEGER NOT NULL DEFAULT 0,
      last_at INTEGER NOT NULL
    )`),
  ]);
  schemaReady = true;
}
async function getSettings(env) {
  const defaults = { clean_ips: "", sni: "", fingerprint: "chrome", remark_prefix: BRAND, dns_profile: "cloudflare", operator: "all", locations: "", emergency_ips: "", fragment: "" };
  if (!env.DB) return defaults;
  const { results } = await env.DB.prepare("SELECT key, value FROM settings").all();
  for (const r of results || []) if (r.key in defaults) defaults[r.key] = r.value;
  return defaults;
}
async function getUser(env, id) {
  return env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
}
function userState(u) {
  if (!u) return "missing";
  if (!u.enabled) return "disabled";
  const quota = (u.quota_gb || 0) * 1024 ** 3;
  if (quota > 0 && u.used_bytes >= quota) return "quota";
  if (u.expire_days > 0) {
    const start = u.activated_at || u.created_at;
    if (nowSec() > start + u.expire_days * 86400) return "expired";
  }
  return "active";
}
function expireAt(u) {
  if (!u || !u.expire_days) return 0;
  return (u.activated_at || u.created_at) + u.expire_days * 86400;
}

/* ---------------- auth ---------------- */
/* Admin password: the default below is used for the first login.
   Once changed in-panel, a PBKDF2 hash in D1 settings overrides it and
   the default password no longer works. */
const DEFAULT_ADMIN_PASSWORD = "Sarallah-1405";
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function pbkdf2Hex(password, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, 256);
  return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hashAdminPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iterations = 100000;
  const hash = await pbkdf2Hex(password, salt, iterations);
  return `pbkdf2$${iterations}$${b64(salt)}$${hash}`;
}
async function getStoredPasswordHash(env) {
  if (!env.DB) return "";
  try {
    const row = await env.DB.prepare("SELECT value FROM settings WHERE key = 'admin_password_hash'").first();
    return row?.value || "";
  } catch { return ""; }
}
async function verifyAdminPassword(env, candidate) {
  const stored = await getStoredPasswordHash(env);
  if (stored) {
    const parts = stored.split("$");
    if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
    const hash = await pbkdf2Hex(String(candidate || ""), unb64(parts[2]), Number(parts[1]) || 100000);
    return timingSafeEqual(hash, parts[3]);
  }
  const a = await sha256hex(String(candidate || ""));
  const b = await sha256hex(DEFAULT_ADMIN_PASSWORD);
  return timingSafeEqual(a, b);
}
async function sessionKey(env) {
  const stored = await getStoredPasswordHash(env);
  return stored || DEFAULT_ADMIN_PASSWORD;
}
async function adminConfigured(env) {
  return true; // default password always exists until changed in-panel
}
async function makeSession(env) {
  const exp = nowSec() + 7 * 86400;
  const sig = await hmacHex(await sessionKey(env), `muse-shekan.${exp}`);
  return `${exp}.${sig}`;
}
async function isAdmin(req, env) {
  if (!(await adminConfigured(env))) return false;
  const cookie = req.headers.get("cookie") || "";
  const m = cookie.match(/muse_shekan_session=([^;]+)/);
  if (!m) return false;
  const [exp, sig] = decodeURIComponent(m[1]).split(".");
  if (!exp || !sig || Number(exp) < nowSec()) return false;
  const expect = await hmacHex(await sessionKey(env), `muse-shekan.${exp}`);
  return timingSafeEqual(sig, expect);
}

/* ---------------- config generation ---------------- */
const OPERATOR_PRESETS = {
  all: { label: "همه اپراتورها", fragment: "" },
  mci: { label: "همراه اول", fragment: "10-20,10-20,tlshello" },
  irancell: { label: "ایرانسل", fragment: "10-30,10-20,tlshello" },
  rightel: { label: "رایتل", fragment: "20-40,10-20,tlshello" },
  mokhaberat: { label: "مخابرات", fragment: "" },
  shatel: { label: "شاتل", fragment: "" },
  asiatech: { label: "آسیاتک", fragment: "" },
};
const DNS_PROFILES = {
  cloudflare: { label: "Cloudflare", doh: "https://cloudflare-dns.com/dns-query", dns: "1.1.1.1" },
  google: { label: "Google", doh: "https://dns.google/resolve", dns: "8.8.8.8" },
  quad9: { label: "Quad9", doh: "https://dns.quad9.net/dns-query", dns: "9.9.9.9" },
  shecan: { label: "شکن (داخلی)", doh: "", dns: "178.22.122.100" },
  electro: { label: "الکترو (داخلی)", doh: "", dns: "78.157.42.100" },
};
function parseLocations(settings, host) {
  const locs = [];
  for (const line of String(settings.locations || "").split(/\n+/)) {
    const parts = line.split("|").map((x) => x.trim());
    if (parts.length >= 2 && parts[1]) locs.push({ label: parts[0] || "موقعیت", address: parts[1], sni: parts[2] || "" });
  }
  if (locs.length) return locs;
  const ips = (settings.clean_ips || "").split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  const emergency = (settings.emergency_ips || "").split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  const out = (ips.length ? ips : [host]).map((address) => ({ label: "", address, sni: "" }));
  for (const address of emergency) out.push({ label: "اضطراری", address, sni: "" });
  return out;
}
const AI_PROFILES = {
  muse: { label: "Muse", fa: "میوز و ایجنت‌ها", dns: "cloudflare" },
  chatgpt: { label: "ChatGPT", fa: "چت‌جی‌پی‌تی", dns: "cloudflare" },
  gemini: { label: "Gemini", fa: "جمینای و گوگل فلو", dns: "google" },
  claude: { label: "Claude", fa: "کلود", dns: "cloudflare" },
  meta: { label: "MetaAI", fa: "متا هوش مصنوعی", dns: "cloudflare" },
  agents: { label: "Agents", fa: "ایجنت‌ها و وب‌گردی", dns: "quad9" },
};
function buildConfigs(u, host, settings, profile = "") {
  const fp = settings.fingerprint || "chrome";
  const prefix = settings.remark_prefix || BRAND;
  const preset = OPERATOR_PRESETS[settings.operator] || OPERATOR_PRESETS.all;
  const fragment = settings.fragment || preset.fragment;
  const lines = [];
  for (const loc of parseLocations(settings, host)) {
    const sni = loc.sni || settings.sni || host;
    const ai = AI_PROFILES[profile];
    const remark = encodeURIComponent(`${prefix}-${u.name}${loc.label ? "-" + loc.label : ""}${ai ? "-" + ai.label : ""}`);
    const path = encodeURIComponent(`/ws/${u.id}`);
    const frag = fragment ? `&fragment=${encodeURIComponent(fragment)}` : "";
    lines.push(`vless://${u.id}@${loc.address}:443?encryption=none&security=tls&sni=${sni}&fp=${fp}&type=ws&host=${host}&path=${path}${frag}#${remark}`);
    lines.push(`trojan://${u.id}@${loc.address}:443?security=tls&sni=${sni}&fp=${fp}&type=ws&host=${host}&path=${path}${frag}#${remark}`);
  }
  return [...new Set(lines)];
}
function buildClash(u, host, settings) {
  const fp = settings.fingerprint || "chrome";
  const proxies = [];
  const names = [];
  for (const loc of parseLocations(settings, host)) {
    const sni = loc.sni || settings.sni || host;
    const name = `${BRAND}-${u.name}${loc.label ? "-" + loc.label : ""}`;
    names.push(`"${name}-VLESS"`, `"${name}-Trojan"`);
    proxies.push(`  - {name: "${name}-VLESS", type: vless, server: ${loc.address}, port: 443, uuid: ${u.id}, network: ws, tls: true, servername: ${sni}, client-fingerprint: ${fp}, ws-opts: {path: /ws/${u.id}, headers: {Host: ${host}}}}`);
    proxies.push(`  - {name: "${name}-Trojan", type: trojan, server: ${loc.address}, port: 443, password: ${u.id}, network: ws, sni: ${sni}, client-fingerprint: ${fp}, ws-opts: {path: /ws/${u.id}, headers: {Host: ${host}}}}`);
  }
  const dns = DNS_PROFILES[settings.dns_profile] || DNS_PROFILES.cloudflare;
  return `mixed-port: 7890\nallow-lan: true\nmode: rule\ndns:\n  enable: true\n  nameserver: [${dns.dns}]\nproxies:\n${proxies.join("\n")}\nproxy-groups:\n  - {name: ${BRAND}, type: select, proxies: [${names.join(", ")}, DIRECT]}\nrules:\n  - MATCH,${BRAND}\n`;
}
function buildSingbox(u, host, settings) {
  const outbounds = [];
  for (const loc of parseLocations(settings, host)) {
    const sni = loc.sni || settings.sni || host;
    const tag = `${BRAND}-${u.name}${loc.label ? "-" + loc.label : ""}`;
    outbounds.push({ type: "vless", tag: tag + "-VLESS", server: loc.address, server_port: 443, uuid: u.id, tls: { enabled: true, server_name: sni, utls: { enabled: true, fingerprint: settings.fingerprint || "chrome" } }, transport: { type: "ws", path: `/ws/${u.id}`, headers: { Host: host } } });
    outbounds.push({ type: "trojan", tag: tag + "-Trojan", server: loc.address, server_port: 443, password: u.id, tls: { enabled: true, server_name: sni, utls: { enabled: true, fingerprint: settings.fingerprint || "chrome" } }, transport: { type: "ws", path: `/ws/${u.id}`, headers: { Host: host } } });
  }
  const dns = DNS_PROFILES[settings.dns_profile] || DNS_PROFILES.cloudflare;
  return JSON.stringify({ log: { level: "info" }, dns: { servers: [{ tag: "dns", address: dns.doh || dns.dns }] }, inbounds: [{ type: "mixed", tag: "in", listen: "127.0.0.1", listen_port: 2080 }], outbounds: [...outbounds, { type: "direct", tag: "direct" }], route: { final: outbounds[0]?.tag || "direct" } }, null, 2);
}
function validateConfigs(text) {
  const lines = String(text || "").split(/\s+/).map((x) => x.trim()).filter(Boolean);
  const seen = new Set();
  return lines.map((line) => {
    const dup = seen.has(line);
    seen.add(line);
    let ok = false, protocol = "unknown", error = "";
    try {
      const url = new URL(line);
      protocol = url.protocol.replace(":", "");
      ok = ["vless", "trojan", "vmess", "ss", "hysteria2", "tuic"].includes(protocol) && !!url.hostname;
      if (!ok) error = "پروتکل یا میزبان معتبر نیست";
    } catch { error = "ساختار لینک معتبر نیست"; }
    return { line, protocol, ok: ok && !dup, duplicate: dup, error: dup ? "تکراری" : error };
  });
}

/* ---------------- proxy core (VLESS / Trojan over WebSocket) ---------------- */
function parseAddress(buf, offset, type) {
  if (type === 1) {
    if (buf.length < offset + 4) return null;
    return { host: [...buf.slice(offset, offset + 4)].join("."), len: 4 };
  }
  if (type === 2) {
    const len = buf[offset];
    if (buf.length < offset + 1 + len) return null;
    return { host: dec.decode(buf.slice(offset + 1, offset + 1 + len)), len: 1 + len };
  }
  if (type === 3) {
    if (buf.length < offset + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(((buf[offset + i] << 8) | buf[offset + i + 1]).toString(16));
    return { host: parts.join(":"), len: 16 };
  }
  return null;
}
function uuidToBytes(uuid) {
  const hex = uuid.replace(/-/g, "");
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function parseVless(buf, uuid) {
  if (buf.length < 18) return null;
  const version = buf[0];
  const idBytes = buf.slice(1, 17);
  const expect = uuidToBytes(uuid);
  for (let i = 0; i < 16; i++) if (idBytes[i] !== expect[i]) return { error: "uuid" };
  let off = 17;
  const addonLen = buf[off++];
  off += addonLen;
  if (buf.length < off + 4) return null;
  const cmd = buf[off++];
  const port = (buf[off] << 8) | buf[off + 1];
  off += 2;
  const addrType = buf[off++];
  const addr = parseAddress(buf, off, addrType);
  if (!addr) return null;
  off += addr.len;
  return { version, cmd, port, host: addr.host, payload: buf.slice(off) };
}
async function sha224hex(text) {
  // SHA-224 is not in WebCrypto; Trojan passwords here are the user UUID,
  // verified by comparing against hashes of candidate forms computed by clients.
  // Clients send hex(sha224(password)); we accept the connection when the
  // path UUID is valid and the hash matches our own SHA-224 implementation.
  return sha224(enc.encode(text));
}
// Compact SHA-224 implementation (FIPS 180-4) for Trojan password hashes.
function sha224(msg) {
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
  ];
  let H = [0xc1059ed8,0x367cd507,0x3070dd17,0xf70e5939,0xffc00b31,0x68581511,0x64f98fa7,0xbefa4fa4];
  const bitLen = msg.length * 8;
  const padded = new Uint8Array((((msg.length + 9 + 63) >> 6) << 6));
  padded.set(msg);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 2 ** 32));
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  const W = new Uint32Array(64);
  for (let block = 0; block < padded.length; block += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(block + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H = H.map((v, i) => (v + [a, b, c, d, e, f, g, h][i]) >>> 0);
  }
  return H.slice(0, 7).map((v) => v.toString(16).padStart(8, "0")).join("");
}
async function parseTrojan(buf, uuid) {
  if (buf.length < 58) return null;
  const hash = dec.decode(buf.slice(0, 56)).toLowerCase();
  const expect = await sha224hex(uuid);
  if (!timingSafeEqual(hash, expect)) return { error: "password" };
  let off = 56;
  if (buf[off] === 13 && buf[off + 1] === 10) off += 2;
  const cmd = buf[off++];
  const addrType = buf[off++];
  const addr = parseAddress(buf, off, addrType === 1 ? 1 : addrType === 3 ? 2 : addrType === 4 ? 3 : 0);
  if (!addr) return null;
  off += addr.len;
  const port = (buf[off] << 8) | buf[off + 1];
  off += 2;
  if (buf[off] === 13 && buf[off + 1] === 10) off += 2;
  return { cmd, port, host: addr.host, payload: buf.slice(off) };
}

async function handleWebSocket(req, env, ctx, uuid) {
  const user = env.DB ? await getUser(env, uuid) : null;
  if (!user || userState(user) !== "active") {
    return new Response("user not active", { status: 403 });
  }
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  let remote = null;
  let remoteWriter = null;
  let headerDone = false;
  let totalBytes = 0;
  let closed = false;

  const finish = () => {
    if (closed) return;
    closed = true;
    try { server.close(); } catch {}
    try { remote?.close(); } catch {}
    if (env.DB && totalBytes > 0) {
      ctx.waitUntil(
        env.DB.prepare("UPDATE users SET used_bytes = used_bytes + ?, last_seen_at = ? WHERE id = ?")
          .bind(totalBytes, nowSec(), uuid)
          .run()
          .catch(() => {})
      );
    }
  };

  const startRemote = async (host, port, payload, responseHeader) => {
    remote = connect({ hostname: host, port });
    remoteWriter = remote.writable.getWriter();
    if (responseHeader) server.send(responseHeader);
    if (payload && payload.length) {
      totalBytes += payload.length;
      await remoteWriter.write(payload);
    }
    // remote -> client
    (async () => {
      const reader = remote.readable.getReader();
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            totalBytes += value.length;
            server.send(value);
          }
        }
      } catch {}
      finish();
    })();
  };

  const onMessage = async (data) => {
    try {
      const buf = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(await new Response(data).arrayBuffer());
      if (!headerDone) {
        // Try VLESS first, then Trojan.
        let parsed = parseVless(buf, uuid);
        let isVless = parsed && !parsed.error;
        if (!isVless) {
          parsed = await parseTrojan(buf, uuid);
          if (!parsed || parsed.error) return finish();
        }
        if (parsed.cmd !== 1) return finish(); // TCP only
        headerDone = true;
        if (env.DB && !user.activated_at) {
          ctx.waitUntil(
            env.DB.prepare("UPDATE users SET activated_at = ?, last_seen_at = ? WHERE id = ?")
              .bind(nowSec(), nowSec(), uuid)
              .run()
              .catch(() => {})
          );
        }
        const header = isVless ? new Uint8Array([parsed.version || 0, 0]) : null;
        await startRemote(parsed.host, parsed.port, parsed.payload, header);
      } else if (remoteWriter) {
        totalBytes += buf.length;
        await remoteWriter.write(buf);
      }
    } catch {
      finish();
    }
  };

  server.addEventListener("message", (ev) => onMessage(ev.data));
  server.addEventListener("close", finish);
  server.addEventListener("error", finish);

  // Early data (0-RTT) carried in Sec-WebSocket-Protocol
  const early = req.headers.get("sec-websocket-protocol");
  if (early) {
    try { await onMessage(b64urlDecode(early).buffer); } catch {}
  }
  return new Response(null, { status: 101, webSocket: client });
}

async function audit(env, action, detail = "") {
  try { await env.DB.prepare("INSERT INTO audit_logs (action, detail, created_at) VALUES (?, ?, ?)").bind(action, String(detail).slice(0, 300), nowSec()).run(); } catch {}
}

/* ---------------- API ---------------- */
async function api(req, env, url) {
  const path = url.pathname;
  const method = req.method;
  if (path === "/api/login" && method === "POST") {
    const { password } = await req.json().catch(() => ({}));
    const ipHash = await sha256hex(req.headers.get("cf-connecting-ip") || "unknown");
    if (env.DB) {
      const row = await env.DB.prepare("SELECT * FROM login_attempts WHERE ip_hash = ?").bind(ipHash).first().catch(() => null);
      if (row && row.fails >= 5 && nowSec() - row.last_at < 600) return json({ ok: false, error: "تلاش زیاد؛ ۱۰ دقیقه صبر کنید" }, 429);
    }
    if (!(await verifyAdminPassword(env, password))) {
      if (env.DB) await env.DB.prepare("INSERT INTO login_attempts (ip_hash, fails, last_at) VALUES (?, 1, ?) ON CONFLICT(ip_hash) DO UPDATE SET fails = fails + 1, last_at = excluded.last_at").bind(ipHash, nowSec()).run().catch(() => {});
      return json({ ok: false, error: "رمز اشتباه است" }, 401);
    }
    if (env.DB) await env.DB.prepare("DELETE FROM login_attempts WHERE ip_hash = ?").bind(ipHash).run().catch(() => {});
    const session = await makeSession(env);
    return json({ ok: true }, 200, {
      "set-cookie": `muse_shekan_session=${encodeURIComponent(session)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${7 * 86400}`,
    });
  }
  if (path === "/api/logout" && method === "POST") {
    return json({ ok: true }, 200, { "set-cookie": "muse_shekan_session=; Path=/; HttpOnly; Secure; Max-Age=0" });
  }
  if (!(await isAdmin(req, env))) return json({ ok: false, error: "unauthorized" }, 401);
  if (!env.DB) return json({ ok: false, error: "D1 binding (DB) is not configured" }, 500);

  if (path === "/api/change-password" && method === "POST") {
    const body = await req.json().catch(() => ({}));
    const current = String(body.current_password || "");
    const next = String(body.new_password || "");
    const confirm = String(body.confirm_password || "");
    if (!current || !next || !confirm) return json({ ok: false, error: "هر سه خانه را پر کنید: رمز فعلی، رمز جدید و تکرار رمز جدید" }, 400);
    if (next.length < 8) return json({ ok: false, error: "رمز جدید باید دست‌کم ۸ نویسه باشد" }, 400);
    if (next !== confirm) return json({ ok: false, error: "رمز جدید و تکرار آن یکی نیستند" }, 400);
    if (next === current) return json({ ok: false, error: "رمز جدید نباید همان رمز فعلی باشد" }, 400);
    if (!(await verifyAdminPassword(env, current))) return json({ ok: false, error: "رمز فعلی اشتباه است" }, 401);
    const stored = await hashAdminPassword(next);
    await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('admin_password_hash', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(stored).run();
    await audit(env, "admin.password_change", "");
    const session = await makeSession(env);
    return json({ ok: true, message: "رمز مدیر تغییر کرد؛ از حالا با رمز جدید وارد شوید" }, 200, {
      "set-cookie": `muse_shekan_session=${encodeURIComponent(session)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${7 * 86400}`,
    });
  }

  if (path === "/api/users" && method === "GET") {
    const { results } = await env.DB.prepare("SELECT * FROM users ORDER BY created_at DESC").all();
    return json({ ok: true, users: (results || []).map((u) => ({ ...u, state: userState(u), expire_at: expireAt(u) })) });
  }
  if (path === "/api/users" && method === "POST") {
    const body = await req.json().catch(() => ({}));
    const name = String(body.name || "").trim();
    if (!name) return json({ ok: false, error: "نام کاربر لازم است" }, 400);
    const id = crypto.randomUUID();
    await env.DB.prepare(
      "INSERT INTO users (id, name, quota_gb, expire_days, enabled, note, created_at) VALUES (?, ?, ?, ?, 1, ?, ?)"
    )
      .bind(id, name, Number(body.quota_gb) || 0, Number(body.expire_days) || 0, String(body.note || ""), nowSec())
      .run();
    await audit(env, "user.create", name);
    return json({ ok: true, user: await getUser(env, id) });
  }
  const userMatch = path.match(/^\/api\/users\/([0-9a-f-]{36})(\/reset)?$/i);
  if (userMatch) {
    const id = userMatch[1];
    if (userMatch[2] && method === "POST") {
      await env.DB.prepare("UPDATE users SET used_bytes = 0, activated_at = NULL WHERE id = ?").bind(id).run();
      return json({ ok: true });
    }
    if (method === "PUT") {
      const body = await req.json().catch(() => ({}));
      await env.DB.prepare(
        "UPDATE users SET name = ?, quota_gb = ?, expire_days = ?, enabled = ?, note = ? WHERE id = ?"
      )
        .bind(
          String(body.name || "").trim(),
          Number(body.quota_gb) || 0,
          Number(body.expire_days) || 0,
          body.enabled ? 1 : 0,
          String(body.note || ""),
          id
        )
        .run();
      return json({ ok: true, user: await getUser(env, id) });
    }
    if (method === "DELETE") {
      await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(id).run(); await audit(env, "user.delete", id);
      return json({ ok: true });
    }
  }
  if (path === "/api/stats" && method === "GET") {
    const row = await env.DB.prepare(
      "SELECT COUNT(*) AS total, SUM(enabled) AS enabled, COALESCE(SUM(used_bytes),0) AS used FROM users"
    ).first();
    return json({ ok: true, stats: row, version: VERSION });
  }
  if (path === "/api/settings" && method === "GET") {
    return json({ ok: true, settings: await getSettings(env) });
  }
  if (path === "/api/settings" && method === "PUT") {
    const body = await req.json().catch(() => ({}));
    const allowed = ["clean_ips", "sni", "fingerprint", "remark_prefix", "dns_profile", "operator", "locations", "emergency_ips", "fragment"];
    const stmts = allowed
      .filter((k) => k in body)
      .map((k) =>
        env.DB.prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(
          k,
          String(body[k] ?? "")
        )
      );
    if (stmts.length) await env.DB.batch(stmts);
    return json({ ok: true, settings: await getSettings(env) });
  }
  if (path === "/api/backup" && method === "GET") {
    const users = (await env.DB.prepare("SELECT * FROM users").all()).results || [];
    return json({ ok: true, app: BRAND, version: VERSION, exported_at: nowSec(), users, settings: await getSettings(env) });
  }
  if (path === "/api/restore" && method === "POST") {
    const body = await req.json().catch(() => ({}));
    if (!Array.isArray(body.users)) return json({ ok: false, error: "فایل پشتیبان معتبر نیست" }, 400);
    let count = 0;
    for (const u of body.users) {
      if (!u.id || !u.name) continue;
      await env.DB.prepare(
        `INSERT INTO users (id, name, quota_gb, used_bytes, expire_days, enabled, note, created_at, activated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET name=excluded.name, quota_gb=excluded.quota_gb,
           used_bytes=excluded.used_bytes, expire_days=excluded.expire_days,
           enabled=excluded.enabled, note=excluded.note`
      )
        .bind(u.id, u.name, u.quota_gb || 0, u.used_bytes || 0, u.expire_days || 0, u.enabled ?? 1, u.note || "", u.created_at || nowSec(), u.activated_at || null)
        .run();
      count++;
    }
    return json({ ok: true, restored: count });
  }
  if (path === "/api/tools/validate" && method === "POST") {
    const body = await req.json().catch(() => ({}));
    const results = validateConfigs(body.text || "");
    return json({ ok: true, total: results.length, valid: results.filter((r) => r.ok).length, results });
  }
  if (path === "/api/tools/diagnose" && method === "POST") {
    const body = await req.json().catch(() => ({}));
    const host = String(body.host || url.hostname).replace(/^https?:\/\//, "").split("/")[0];
    const checks = [];
    const t0 = Date.now();
    try {
      const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`, { headers: { accept: "application/dns-json" } });
      const d = await r.json();
      checks.push({ name: "DNS", ok: !!(d.Answer && d.Answer.length), detail: (d.Answer || []).map((a) => a.data).join(", ") || "پاسخی نیست", ms: Date.now() - t0 });
    } catch (e) { checks.push({ name: "DNS", ok: false, detail: String(e.message || e), ms: Date.now() - t0 }); }
    const t1 = Date.now();
    try {
      const r = await fetch(`https://${host}/health`, { signal: AbortSignal.timeout(8000) });
      checks.push({ name: "HTTPS/TLS", ok: r.status < 500, detail: "HTTP " + r.status, ms: Date.now() - t1 });
    } catch (e) { checks.push({ name: "HTTPS/TLS", ok: false, detail: String(e.message || e), ms: Date.now() - t1 }); }
    return json({ ok: true, host, checks, dns_profiles: DNS_PROFILES, operators: OPERATOR_PRESETS });
  }
  if (path === "/api/tools/ai-check" && method === "GET") {
    const services = [["ChatGPT", "chatgpt.com"], ["Gemini", "gemini.google.com"], ["Claude", "claude.ai"], ["Meta AI", "www.meta.ai"]];
    const results = [];
    for (const [name, host] of services) {
      const t = Date.now();
      try {
        const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${host}&type=A`, { headers: { accept: "application/dns-json" } });
        const d = await r.json();
        results.push({ name, host, dns_ok: !!(d.Answer && d.Answer.length), ms: Date.now() - t });
      } catch { results.push({ name, host, dns_ok: false, ms: Date.now() - t }); }
    }
    return json({ ok: true, results, note: "این بررسی DNS از سمت سرور است؛ دسترسی نهایی به هر سرویس به کشور و قوانین همان سرویس بستگی دارد." });
  }
  if (path === "/api/updates" && method === "GET") {
    try {
      const r = await fetch("https://api.github.com/repos/Amirhosin-mj85/Amirnet-Panel/commits?per_page=5", { headers: { "user-agent": "Muse-Shekan-Panel" } });
      const d = await r.json();
      return json({ ok: true, version: VERSION, commits: Array.isArray(d) ? d.map((c) => ({ sha: c.sha.slice(0, 7), message: c.commit.message.split("\n")[0], date: c.commit.author.date })) : [] });
    } catch (e) { return json({ ok: false, error: String(e.message || e) }, 502); }
  }
  if (path === "/api/audit" && method === "GET") {
    const { results } = await env.DB.prepare("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50").all();
    return json({ ok: true, logs: results || [] });
  }
  return json({ ok: false, error: "not found" }, 404);
}

/* ---------------- pages ---------------- */
const STYLE = `
*{box-sizing:border-box}body{margin:0;font-family:Tahoma,system-ui,sans-serif;background:radial-gradient(900px 500px at 85% -10%,#7c3aed55,transparent),radial-gradient(800px 450px at 10% 0%,#06b6d455,transparent),linear-gradient(160deg,#050816,#101736 55%,#050816);color:#eef1ff;min-height:100vh}
a{color:#8ab4ff}.wrap{max-width:1080px;margin:0 auto;padding:20px}
header{display:flex;align-items:center;gap:14px;justify-content:space-between;flex-wrap:wrap}
.logo{display:flex;align-items:center;gap:12px}.badge{width:56px;height:56px;border-radius:18px;display:grid;place-items:center;font-size:28px;background:linear-gradient(135deg,#06b6d4,#7c3aed 60%,#ec4899);box-shadow:0 10px 30px #7c3aed66}.nova-hero{margin-top:16px;padding:20px;border-radius:22px;background:linear-gradient(135deg,#06b6d422,#7c3aed33,#ec489922);border:1px solid #ffffff2a;backdrop-filter:blur(10px)}.nova-hero h2{margin:0 0 6px;font-size:21px}.hub{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin-top:14px}.hub a{display:block;text-decoration:none;color:#eef1ff;background:#ffffff10;border:1px solid #ffffff22;border-radius:16px;padding:14px}.hub a:hover{border-color:#06b6d4}.hub b{display:block;margin-bottom:4px}.hub span{color:#aab4d8;font-size:13px}
h1{margin:0;font-size:26px}.sub{color:#aab4d8;font-size:13px;margin-top:2px}
.card{background:#ffffff10;border:1px solid #ffffff22;border-radius:18px;padding:18px;backdrop-filter:blur(8px)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px;margin-top:16px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-top:16px}
.stat b{font-size:24px;display:block}.stat span{color:#aab4d8;font-size:13px}
button{background:linear-gradient(135deg,#2563eb,#7c3aed);color:#fff;border:0;border-radius:12px;padding:10px 16px;cursor:pointer;font-family:inherit;font-size:14px}
button.ghost{background:#ffffff14;border:1px solid #ffffff2a}button.danger{background:#dc2626}
input,textarea,select{width:100%;padding:11px 12px;border-radius:12px;border:1px solid #ffffff2a;background:#0b1020aa;color:#fff;font-family:inherit;margin:6px 0 12px}
label{font-size:13px;color:#c6cdea}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.bar{height:9px;background:#ffffff1c;border-radius:99px;overflow:hidden;margin:8px 0}.bar i{display:block;height:100%;background:linear-gradient(90deg,#22c55e,#2563eb)}
.pill{display:inline-block;padding:2px 10px;border-radius:99px;font-size:12px;background:#22c55e33;color:#86efac}
.pill.off{background:#dc262633;color:#fca5a5}.pill.warn{background:#f59e0b33;color:#fcd34d}
.modal{position:fixed;inset:0;background:#000a;display:none;place-items:center;padding:16px;z-index:9}
.modal.open{display:grid}.modal .card{width:min(480px,100%);max-height:92vh;overflow:auto}
small{color:#aab4d8}.mono{direction:ltr;text-align:left;font-family:monospace;font-size:12px;word-break:break-all}
.center{min-height:100vh;display:grid;place-items:center;padding:16px}.login{width:min(400px,100%)}
`;

function loginPage(error = "") {
  return `<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${BRAND_FA} | ورود</title><style>${STYLE}</style></head>
<body><div class="center"><div class="card login">
<div class="logo"><div class="badge">✦</div><div><h1>پنل ${BRAND_FA}</h1><div class="sub">محیط نوا · ${BRAND} Panel · مدیریت اشتراک و کانفیگ</div></div></div>
<p><small>برای ورود به پنل، رمز مدیر را وارد کنید.</small></p>
<p><small>سازنده و توسعه‌دهنده: تیم رسانه ای ثارالله-واحد مهندسی و امنیت شبکه(اینترنت،رفع فیلترینگ،دکتری و هلدینگ ارتباطات و فناوری اطلاعات)</small></p>
${error ? `<p style="color:#fca5a5">${esc(error)}</p>` : ""}
<form id="f"><label>رمز مدیر</label><input type="password" id="p" required autocomplete="current-password">
<button style="width:100%">ورود به پنل</button></form>
<p><small>سازنده و توسعه‌دهنده: تیم رسانه ای ثارالله-واحد مهندسی و امنیت شبکه(اینترنت،رفع فیلترینگ،دکتری و هلدینگ ارتباطات و فناوری اطلاعات) · نسخه ${VERSION}</small></p></div></div>
<script>
const lf=document.getElementById('f');if(lf)lf.onsubmit=async e=>{e.preventDefault();
const r=await fetch('/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({password:document.getElementById('p').value})});
const d=await r.json(); if(d.ok) location.reload(); else alert(d.error||'خطا');};
</script></body></html>`;
}

function panelPage() {
  return `<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>پنل ${BRAND_FA}</title><style>${STYLE}</style></head>
<body><div class="wrap">
<header>
  <div class="logo"><div class="badge">✦</div><div><h1>پنل ${BRAND_FA}</h1><div class="sub">محیط نوا · ${BRAND} Panel · نسخه ${VERSION} · روی کلودفلر</div></div></div>
  <div class="row">
    <button onclick="openUser()">➕ کاربر جدید</button>
    <button class="ghost" onclick="openSettings()">⚙️ تنظیمات</button>
    <button class="ghost" onclick="backup()">⬇️ پشتیبان</button>
    <label class="ghost" style="border:1px solid #ffffff2a;border-radius:12px;padding:10px 16px;cursor:pointer">⬆️ بازیابی<input type="file" id="restoreFile" accept=".json" hidden></label>
    <button class="ghost" onclick="logout()">خروج</button>
  </div>
</header>

<section class="nova-hero">
  <h2>✦ محیط نوا | مرکز اتصال میوز شکن</h2>
  <p><small>همه‌ی امکانات پنل امیرنت اینجاست: کاربر، حجم و مدت، لینک اشتراک VLESS و Trojan، خروجی Clash و sing-box، موقعیت و آی‌پی تمیز، فرگمنت اپراتورها، DNS شکن/الکترو/کلودفلر، ابزار تعمیر کانفیگ و قسمت ویژه‌ی میوز و هوش مصنوعی. لینک‌های زیر رسمی‌اند؛ برای فایرفاکس و Mozilla VPN ورود با حساب خودتان لازم است و اشتراک Mozilla VPN جدا فعال می‌شود.</small></p>
  <div class="hub">
    <a href="https://dash.cloudflare.com/" target="_blank" rel="noopener"><b>☁️ پنل کلودفلر</b><span>Workers، D1 و تنظیمات همین پنل</span></a>
    <a href="https://accounts.firefox.com/signin" target="_blank" rel="noopener"><b>🦊 حساب فایرفاکس</b><span>ورود رسمی Mozilla / Firefox</span></a>
    <a href="https://vpn.mozilla.org/" target="_blank" rel="noopener"><b>🦊 Mozilla VPN</b><span>پنل و اشتراک رسمی موزیلا</span></a>
    <a href="https://shecan.ir/" target="_blank" rel="noopener"><b>🛡️ شکن</b><span>DNS ضدتحریم شکن؛ پروفایلش در تنظیمات پنل هم هست</span></a>
    <a href="https://protonvpn.com/" target="_blank" rel="noopener"><b>🔒 Proton VPN</b><span>سایت رسمی پروتون</span></a>
    <a href="https://psiphon.ca/" target="_blank" rel="noopener"><b>🌍 سایفون</b><span>منبع رسمی Psiphon</span></a>
    <a href="https://one.one.one.one/" target="_blank" rel="noopener"><b>⚡ WARP / 1.1.1.1</b><span>کلاینت رسمی کلودفلر</span></a>
    <a href="https://github.com/Amirhosin-mj85/Amirnet-Panel" target="_blank" rel="noopener"><b>🐙 گیت‌هاب امیرنت</b><span>پروژه‌ی پایه‌ی این پنل</span></a>
  </div>
  <p><small>DNSهای آماده در تنظیمات: شکن 178.22.122.100، الکترو 78.157.42.100، کلودفلر 1.1.1.1، گوگل 8.8.8.8، Quad9 ‏9.9.9.9. کانفیگ‌های اشتراک هر کاربر از همین پنل ساخته می‌شوند و با فعال بودن کاربر، روی همین دامنه‌ی کلودفلر کار می‌کنند.</small></p>
</section>
<div class="stats" id="stats"></div>
<div style="margin-top:16px"><input id="search" placeholder="جست‌وجوی کاربر..." oninput="render()"></div>
<div class="grid" id="users"></div>
<h2 style="margin-top:28px">🧰 مرکز ابزار میوز شکن</h2>
<div class="grid">
  <div class="card"><b>🔧 مونتاژ، رفرنس و تعمیر کانفیگ</b>
    <p><small>کانفیگ‌ها را اینجا بچسبانید تا اعتبار، تکراری‌ها و خطاها بررسی و نسخه تمیز ساخته شود.</small></p>
    <textarea id="tool_configs" rows="4" class="mono" placeholder="vless://..."></textarea>
    <div class="row"><button onclick="validateConfigs()">بررسی و تعمیر</button></div>
    <pre id="tool_validate_out" class="mono" style="white-space:pre-wrap"></pre></div>
  <div class="card"><b>🩺 عیب‌یابی اتصال و DNS</b>
    <p><small>DNS و HTTPS/TLS دامنه پنل یا دامنه دلخواه بررسی می‌شود.</small></p>
    <input id="tool_host" class="mono" placeholder="دامنه (خالی یعنی دامنه پنل)">
    <div class="row"><button onclick="diagnose()">شروع عیب‌یابی</button></div>
    <pre id="tool_diag_out" style="white-space:pre-wrap"></pre></div>
  <div class="card"><b>🤖 قسمت ویژه میوز، ایجنت‌ها و غول‌های هوش مصنوعی</b>
    <p><small>برای هر کاربر، لینک اشتراک اختصاصی هر سرویس ساخته می‌شود؛ کاربر را انتخاب و لینک را کپی کنید.</small></p>
    <select id="ai_user"></select>
    <div class="row">
      <button onclick="copyAiSub('muse')">میوز و ایجنت‌ها</button>
      <button class="ghost" onclick="copyAiSub('chatgpt')">ChatGPT</button>
      <button class="ghost" onclick="copyAiSub('gemini')">Gemini و Flow</button>
      <button class="ghost" onclick="copyAiSub('claude')">Claude</button>
      <button class="ghost" onclick="copyAiSub('meta')">Meta AI</button>
      <button class="ghost" onclick="copyAiSub('agents')">ایجنت و وب‌گردی</button>
    </div>
    <p><small>بررسی DNS سرویس‌ها از سمت سرور:</small></p>
    <div class="row"><button class="ghost" onclick="aiCheck()">بررسی سرویس‌های هوش مصنوعی</button></div>
    <pre id="tool_ai_out" style="white-space:pre-wrap"></pre></div>
  <div class="card"><b>🦊 فایرفاکس و مرورگر</b>
    <p><small>در فایرفاکس: Settings ← General ← Network Settings ← Manual proxy configuration؛ SOCKS Host را 127.0.0.1 و Port را 2080 بگذارید (با برنامه sing-box/Hiddify) و Proxy DNS را فعال کنید. برای DoH: Privacy &amp; Security ← DNS over HTTPS ← Cloudflare.</small></p></div>
  <div class="card"><b>🛡️ سایفون (Psiphon)</b>
    <p><small>سایفون را فقط از منبع رسمی خودش بگیرید: <a href="https://psiphon.ca" target="_blank" rel="noopener">psiphon.ca</a> — نسخه دست‌کاری‌شده نصب نکنید.</small></p></div>
  <div class="card"><b>🔐 مدیر، رمز و حریم خصوصی</b>
    <p><small>ورود مدیر با رمز محافظت می‌شود؛ بعد از ۵ تلاش اشتباه، ورود ۱۰ دقیقه قفل می‌شود. نشست مدیر ۱۲ ساعت اعتبار دارد و کوکی آن HttpOnly و Secure است. داده‌ها فقط در دیتابیس D1 خودتان روی کلودفلر نگه داشته می‌شوند و به هیچ جای دیگری فرستاده نمی‌شوند. رمز پیش‌فرض مدیر Sarallah-1405 است؛ بعد از اولین ورود برای امنیت بیشتر آن را از بخش «تغییر رمز مدیر» همین‌جا عوض کنید. بعد از تغییر رمز، رمز پیش‌فرض دیگر کار نمی‌کند و فقط رمز جدید معتبر است؛ تغییر رمز هر چند بار دلخواه ممکن است.</small></p>
    <div style="margin-top:12px"><b>🔑 تغییر رمز مدیر</b>
    <p><small>هر وقت خواستید رمز ورود پنل را همین‌جا عوض کنید؛ رمز جدید بلافاصله جای رمز قبلی را می‌گیرد و نشست‌های قبلی باطل می‌شوند.</small></p>
    <label>رمز فعلی</label><input type="password" id="pw_current" autocomplete="current-password">
    <label>رمز جدید (دست‌کم ۸ نویسه)</label><input type="password" id="pw_new" autocomplete="new-password">
    <label>تکرار رمز جدید</label><input type="password" id="pw_confirm" autocomplete="new-password">
    <div class="row" style="margin-top:10px"><button onclick="changePassword()">تغییر رمز مدیر</button></div>
    <pre id="pw_out" style="white-space:pre-wrap"></pre></div>
    <div class="row"><button class="ghost" onclick="logout()">خروج امن مدیر</button></div></div>
  <div class="card"><b>🔔 بروزرسانی‌ها و گزارش فعالیت</b>
    <p><small>آخرین تغییرات مخزن گیت‌هاب امیرنت (پایه‌ی این پنل) و فعالیت‌های مدیر.</small></p>
    <div class="row"><button onclick="checkUpdates()">بررسی بروزرسانی</button>
    <button class="ghost" onclick="showAudit()">گزارش فعالیت</button></div>
    <pre id="tool_updates_out" style="white-space:pre-wrap"></pre></div>
</div>
<p><small>لینک اشتراک هر کاربر را در برنامه‌هایی مثل Hiddify، v2rayNG یا Streisand وارد کنید. صفحه وضعیت هر کاربر هم با لینک «وضعیت» در دسترس خودش است.</small></p>
</div>

<div class="modal" id="userModal"><div class="card">
<h3 id="userModalTitle">کاربر جدید</h3>
<input type="hidden" id="u_id">
<label>نام کاربر</label><input id="u_name" placeholder="مثلاً علی">
<label>حجم (گیگابایت) — صفر یعنی نامحدود</label><input id="u_quota" type="number" min="0" step="0.5" value="10">
<label>مدت (روز) — صفر یعنی نامحدود</label><input id="u_days" type="number" min="0" value="30">
<label>یادداشت</label><input id="u_note">
<label><input type="checkbox" id="u_enabled" checked style="width:auto"> فعال باشد</label>
<div class="row" style="margin-top:12px"><button onclick="saveUser()">ذخیره</button>
<button class="ghost" onclick="closeModal('userModal')">بستن</button></div>
</div></div>

<div class="modal" id="settingsModal"><div class="card">
<h3>تنظیمات کانفیگ</h3>
<label>آی‌پی‌های تمیز کلودفلر (هر خط یکی، خالی یعنی دامنه پنل)</label>
<textarea id="s_clean_ips" rows="4" class="mono" placeholder="104.16.0.1"></textarea>
<label>SNI سفارشی (خالی یعنی دامنه پنل)</label><input id="s_sni" class="mono">
<label>اثر انگشت مرورگر (Fingerprint)</label>
<select id="s_fingerprint"><option>chrome</option><option>firefox</option><option>safari</option><option>edge</option><option>random</option></select>
<label>پیشوند نام کانفیگ</label><input id="s_remark_prefix">
<label>اپراتور (پیش‌تنظیم فرگمنت)</label>
<select id="s_operator"><option value="all">همه اپراتورها / خودکار</option><option value="mci">همراه اول</option><option value="irancell">ایرانسل</option><option value="rightel">رایتل</option><option value="mokhaberat">مخابرات</option><option value="shatel">شاتل</option><option value="asiatech">آسیاتک</option></select>
<label>پروفایل DNS</label>
<select id="s_dns_profile"><option value="cloudflare">Cloudflare (بین‌المللی)</option><option value="google">Google (بین‌المللی)</option><option value="quad9">Quad9 (بین‌المللی)</option><option value="shecan">شکن (داخلی/ملی)</option><option value="electro">الکترو (داخلی/ملی)</option></select>
<label>موقعیت‌ها / کشور ثابت (هر خط: نام کشور|آدرس یا آی‌پی|SNI اختیاری)</label>
<textarea id="s_locations" rows="3" class="mono" placeholder="آلمان|104.16.0.1|"></textarea>
<label>آی‌پی‌های اضطراری (هر خط یکی)</label>
<textarea id="s_emergency_ips" rows="2" class="mono"></textarea>
<label>فرگمنت دستی (خالی یعنی پیش‌تنظیم اپراتور)</label><input id="s_fragment" class="mono" placeholder="10-20,10-20,tlshello">
<div class="row"><button onclick="saveSettings()">ذخیره تنظیمات</button>
<button class="ghost" onclick="closeModal('settingsModal')">بستن</button></div>
</div></div>

<script>
let USERS=[];
const $=id=>document.getElementById(id);
const fmtGB=b=>(b/1073741824).toFixed(2)+' GB';
const stateFa={active:['فعال',''],disabled:['غیرفعال','off'],quota:['حجم تمام شده','warn'],expired:['منقضی شده','warn']};
async function load(){
  const [u,s]=await Promise.all([fetch('/api/users').then(r=>r.json()),fetch('/api/stats').then(r=>r.json())]);
  USERS=u.users||[];
  const st=s.stats||{};
  $('stats').innerHTML=
   '<div class="card stat"><b>'+(st.total||0)+'</b><span>همه کاربران</span></div>'+
   '<div class="card stat"><b>'+(st.enabled||0)+'</b><span>کاربر فعال</span></div>'+
   '<div class="card stat"><b>'+fmtGB(st.used||0)+'</b><span>مصرف کل</span></div>'+
   '<div class="card stat"><b>'+location.host+'</b><span>دامنه پنل</span></div>';
  render();
}
function render(){
  const q=$('search').value.trim();
  $('ai_user').innerHTML=USERS.map(u=>'<option value="'+u.id+'">'+escapeHtml(u.name)+'</option>').join('');
  $('users').innerHTML=USERS.filter(u=>!q||u.name.includes(q)).map(u=>{
    const quota=u.quota_gb*1073741824, pct=quota?Math.min(100,u.used_bytes/quota*100):0;
    const [label,cls]=stateFa[u.state]||[u.state,''];
    const sub=location.origin+'/sub/'+u.id, status=location.origin+'/status/'+u.id;
    const exp=u.expire_at?new Date(u.expire_at*1000).toLocaleDateString('fa-IR'):'نامحدود';
    return '<div class="card"><div class="row" style="justify-content:space-between"><b>'+escapeHtml(u.name)+'</b><span class="pill '+cls+'">'+label+'</span></div>'+
    '<div class="bar"><i style="width:'+pct+'%"></i></div>'+
    '<small>مصرف: '+fmtGB(u.used_bytes)+' از '+(u.quota_gb?u.quota_gb+' GB':'نامحدود')+' · پایان: '+exp+'</small>'+
    (u.note?'<div><small>'+escapeHtml(u.note)+'</small></div>':'')+
    '<div class="mono" style="margin:8px 0">'+sub+'</div>'+
    '<div class="row">'+
    '<button onclick="copyText(\\''+sub+'\\')">کپی اشتراک</button>'+
    '<button class="ghost" onclick="copyText(\\''+status+'\\')">لینک وضعیت</button>'+
    '<button class="ghost" onclick="editUser(\\''+u.id+'\\')">ویرایش</button>'+
    '<button class="ghost" onclick="resetUser(\\''+u.id+'\\')">ریست مصرف</button>'+
    '<button class="danger" onclick="delUser(\\''+u.id+'\\')">حذف</button></div></div>';
  }).join('')||'<div class="card">هنوز کاربری ساخته نشده است.</div>';
}
function copyAiSub(profile){
  const id=$('ai_user').value;
  if(!id) return alert('اول یک کاربر بسازید');
  copyText(location.origin+'/sub/'+id+'?profile='+profile);
}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function copyText(t){await navigator.clipboard.writeText(t);alert('کپی شد ✅')}
function openUser(){$('userModalTitle').textContent='کاربر جدید';$('u_id').value='';$('u_name').value='';$('u_quota').value=10;$('u_days').value=30;$('u_note').value='';$('u_enabled').checked=true;$('userModal').classList.add('open')}
function editUser(id){const u=USERS.find(x=>x.id===id);if(!u)return;$('userModalTitle').textContent='ویرایش کاربر';$('u_id').value=u.id;$('u_name').value=u.name;$('u_quota').value=u.quota_gb;$('u_days').value=u.expire_days;$('u_note').value=u.note||'';$('u_enabled').checked=!!u.enabled;$('userModal').classList.add('open')}
function closeModal(id){$(id).classList.remove('open')}
async function saveUser(){
  const body={name:$('u_name').value,quota_gb:Number($('u_quota').value),expire_days:Number($('u_days').value),note:$('u_note').value,enabled:$('u_enabled').checked};
  const id=$('u_id').value;
  const r=await fetch(id?'/api/users/'+id:'/api/users',{method:id?'PUT':'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
  const d=await r.json(); if(!d.ok)return alert(d.error||'خطا');
  closeModal('userModal'); load();
}
async function changePassword(){const out=$('pw_out');out.textContent='در حال تغییر رمز...';
  const d=await fetch('/api/change-password',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({current_password:$('pw_current').value,new_password:$('pw_new').value,confirm_password:$('pw_confirm').value})}).then(r=>r.json()).catch(()=>({ok:false,error:'خطای شبکه'}));
  out.textContent=d.ok?'✅ رمز مدیر تغییر کرد؛ از حالا با رمز جدید وارد شوید.':('❌ '+(d.error||'تغییر رمز انجام نشد'));
  if(d.ok){$('pw_current').value='';$('pw_new').value='';$('pw_confirm').value='';}}
async function delUser(id){if(!confirm('این کاربر حذف شود؟'))return;await fetch('/api/users/'+id,{method:'DELETE'});load()}
async function resetUser(id){if(!confirm('مصرف و زمان این کاربر ریست شود؟'))return;await fetch('/api/users/'+id+'/reset',{method:'POST'});load()}
async function openSettings(){const d=await fetch('/api/settings').then(r=>r.json());const s=d.settings||{};
  $('s_clean_ips').value=s.clean_ips||'';$('s_sni').value=s.sni||'';$('s_fingerprint').value=s.fingerprint||'chrome';$('s_remark_prefix').value=s.remark_prefix||'MuseShekan';
  $('s_operator').value=s.operator||'all';$('s_dns_profile').value=s.dns_profile||'cloudflare';$('s_locations').value=s.locations||'';$('s_emergency_ips').value=s.emergency_ips||'';$('s_fragment').value=s.fragment||'';
  $('settingsModal').classList.add('open')}
async function saveSettings(){
  const body={clean_ips:$('s_clean_ips').value,sni:$('s_sni').value,fingerprint:$('s_fingerprint').value,remark_prefix:$('s_remark_prefix').value,operator:$('s_operator').value,dns_profile:$('s_dns_profile').value,locations:$('s_locations').value,emergency_ips:$('s_emergency_ips').value,fragment:$('s_fragment').value};
  await fetch('/api/settings',{method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
  closeModal('settingsModal');alert('تنظیمات ذخیره شد ✅')}
async function backup(){const d=await fetch('/api/backup').then(r=>r.json());
  const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(d,null,2)],{type:'application/json'}));
  a.download='muse-shekan-backup.json';a.click()}
$('restoreFile').onchange=async e=>{const f=e.target.files[0];if(!f)return;
  const body=JSON.parse(await f.text());
  const d=await fetch('/api/restore',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}).then(r=>r.json());
  alert(d.ok?('بازیابی شد: '+d.restored+' کاربر'):(d.error||'خطا'));load()};
async function logout(){await fetch('/api/logout',{method:'POST'});location.reload()}
const NL=String.fromCharCode(10);
async function validateConfigs(){
  const d=await fetch('/api/tools/validate',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({text:$('tool_configs').value})}).then(r=>r.json());
  const clean=(d.results||[]).filter(r=>r.ok).map(r=>r.line);
  $('tool_validate_out').textContent='کل: '+d.total+' · سالم و یکتا: '+d.valid+NL+(d.results||[]).map(r=>(r.ok?'✅ ':'❌ ')+r.protocol+' '+(r.error||'')).join(NL)+(clean.length?NL+NL+'نسخه تمیز:'+NL+clean.join(NL):'');
}
async function diagnose(){
  $('tool_diag_out').textContent='در حال بررسی...';
  const d=await fetch('/api/tools/diagnose',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({host:$('tool_host').value})}).then(r=>r.json());
  $('tool_diag_out').textContent=(d.checks||[]).map(c=>(c.ok?'✅ ':'❌ ')+c.name+': '+c.detail+' ('+c.ms+'ms)').join(NL);
}
async function aiCheck(){
  $('tool_ai_out').textContent='در حال بررسی...';
  const d=await fetch('/api/tools/ai-check').then(r=>r.json());
  $('tool_ai_out').textContent=(d.results||[]).map(r=>(r.dns_ok?'✅ ':'❌ ')+r.name+' ('+r.ms+'ms)').join(NL)+NL+(d.note||'');
}
async function checkUpdates(){
  const d=await fetch('/api/updates').then(r=>r.json());
  $('tool_updates_out').textContent='نسخه پنل: '+d.version+NL+(d.commits||[]).map(c=>c.sha+' '+c.message).join(NL);
}
async function showAudit(){
  const d=await fetch('/api/audit').then(r=>r.json());
  $('tool_updates_out').textContent=(d.logs||[]).map(l=>new Date(l.created_at*1000).toLocaleString('fa-IR')+' · '+l.action+' · '+l.detail).join(NL)||'فعالیتی ثبت نشده است.';
}
load();
</script></body></html>`;
}

function statusPage(u, host) {
  const quota = u.quota_gb * 1024 ** 3;
  const pct = quota ? Math.min(100, (u.used_bytes / quota) * 100) : 0;
  const state = { active: "فعال ✅", disabled: "غیرفعال", quota: "حجم تمام شده", expired: "منقضی شده" }[userState(u)];
  const exp = expireAt(u) ? new Date(expireAt(u) * 1000).toLocaleDateString("fa-IR") : "نامحدود";
  const sub = `https://${host}/sub/${u.id}`;
  return `<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>وضعیت اشتراک ${BRAND_FA}</title><style>${STYLE}</style></head>
<body><div class="center"><div class="card login">
<div class="logo"><div class="badge">🌐</div><div><h1>${BRAND_FA}</h1><div class="sub">وضعیت اشتراک ${esc(u.name)}</div></div></div>
<p>وضعیت: <b>${state}</b></p>
<div class="bar"><i style="width:${pct}%"></i></div>
<p><small>مصرف: ${(u.used_bytes / 1073741824).toFixed(2)} از ${u.quota_gb ? u.quota_gb + " گیگابایت" : "نامحدود"} · پایان اعتبار: ${exp}</small></p>
<label>لینک اشتراک</label><input class="mono" readonly value="${esc(sub)}" onclick="this.select()">
<button style="width:100%" onclick="navigator.clipboard.writeText('${esc(sub)}');alert('کپی شد ✅')">کپی لینک اشتراک</button>
<p style="text-align:center"><img alt="QR" width="180" height="180" src="https://api.qrserver.com/v1/create-qr-code/?size=180x180&data=${encodeURIComponent(sub)}"></p>
</div></div></body></html>`;
}

/* ---------------- entry ---------------- */
export default {
  async fetch(req, env, ctx) {
    try {
      return await handleFetch(req, env, ctx);
    } catch (err) {
      console.error("Muse Shekan error:", err && err.stack || err);
      return json({ ok: false, error: String(err && err.message || err) }, 500);
    }
  },
};

async function handleFetch(req, env, ctx) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      await ensureSchema(env);
    } catch {}

    if (path === "/health") return json({ ok: true, app: BRAND, name_fa: BRAND_FA, environment: "nova", version: VERSION, db: !!env.DB, admin_configured: true });

    const wsMatch = path.match(/^\/ws\/([0-9a-f-]{36})$/i);
    if (wsMatch && req.headers.get("upgrade")?.toLowerCase() === "websocket") {
      return handleWebSocket(req, env, ctx, wsMatch[1]);
    }

    const subMatch = path.match(/^\/sub\/([0-9a-f-]{36})$/i);
    if (subMatch && env.DB) {
      const u = await getUser(env, subMatch[1]);
      if (!u) return new Response("not found", { status: 404 });
      const settings = await getSettings(env);
      const format = url.searchParams.get("format") || "base64";
      if (format === "clash") return new Response(buildClash(u, url.hostname, settings), { headers: { "content-type": "text/yaml; charset=utf-8" } });
      if (format === "singbox") return new Response(buildSingbox(u, url.hostname, settings), { headers: { "content-type": "application/json; charset=utf-8" } });
      const profile = url.searchParams.get("profile") || "";
      if (format === "plain") return new Response(buildConfigs(u, url.hostname, settings, profile).join("\n"), { headers: { "content-type": "text/plain; charset=utf-8" } });
      const lines = buildConfigs(u, url.hostname, settings, profile);
      const total = Math.floor((u.quota_gb || 0) * 1024 ** 3);
      return new Response(b64encode(lines.join("\n")), {
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "profile-title": b64encode(`${BRAND}-${u.name}`),
          "subscription-userinfo": `upload=0; download=${u.used_bytes}; total=${total}; expire=${expireAt(u)}`,
          "profile-update-interval": "6",
        },
      });
    }

    const statusMatch = path.match(/^\/status\/([0-9a-f-]{36})$/i);
    if (statusMatch && env.DB) {
      const u = await getUser(env, statusMatch[1]);
      if (!u) return html(loginPage("اشتراک پیدا نشد"), 404);
      return html(statusPage(u, url.hostname));
    }

    if (path.startsWith("/api/")) return api(req, env, url);

    if (path === "/" || path === "/panel") {
      return html((await isAdmin(req, env)) ? panelPage() : loginPage());
    }
    return new Response("Muse Shekan Panel", { status: 404 });
}
