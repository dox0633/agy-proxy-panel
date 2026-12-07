// Antigravity IDE 代理桥接（安全加固版 2026-11-27）
// 背景：安装目录内并无独立 undici 模块，旧版只探测外部 undici 目录，
//       setGlobalDispatcher 从未生效 → 主进程 Node fetch 直连 → 撞 DNS 污染 + AGS 阻断 → context canceled。
// 本版三层兜底：
//   1) 仍尝试 undici（外部目录 / require('undici')），命中则 setGlobalDispatcher；
//   2) patch globalThis.fetch：非白名单域名走 HTTP CONNECT 隧道到代理；
//      加固项：跨源重定向剥离敏感头、重定向目标走 bypass、支持二进制/Request body、
//      GET/HEAD 不强塞 Content-Length、支持 AbortSignal 与连接超时；
//   3) 保留 localhost/内网直连，避免 IDE ↔ language_server 本地 RPC 被代理化。
'use strict';

const PROXY = process.env.HTTPS_PROXY || process.env.https_proxy ||
              process.env.HTTP_PROXY || process.env.http_proxy || '';

const NO_PROXY = (process.env.NO_PROXY || process.env.no_proxy || '')
  .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);

function ipToInt(ip) {
  const p = String(ip).split('.').map(Number);
  if (p.length !== 4 || p.some(n => isNaN(n))) return -1;
  return (((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0);
}
function inCidr(ip, cidr) {
  const [base, bitsStr] = String(cidr).split('/');
  const bits = parseInt(bitsStr, 10);
  const ipi = ipToInt(ip), bi = ipToInt(base);
  if (ipi < 0 || bi < 0 || isNaN(bits)) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return ((ipi & mask) === (bi & mask));
}
function bypass(host) {
  const h = String(host).toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h === '::1' || h.startsWith('127.')) return true;
  for (const rule of NO_PROXY) {
    if (!rule || rule === '*') continue;
    if (rule.includes('/')) { if (inCidr(h, rule)) return true; continue; }
    if (rule.startsWith('.')) { if (h.endsWith(rule) || h === rule.slice(1)) return true; continue; }
    if (h === rule || h.endsWith('.' + rule)) return true;
  }
  return false;
}

// ---- 层 1：undici dispatcher（若环境里确实有 undici）----
try {
  if (PROXY) {
    const path = require('path');
    const fs = require('fs');
    const candidates = [];
    try {
      const exeDir = path.dirname(process.execPath || '');
      candidates.push(path.join(exeDir, 'resources', 'app', 'node_modules', 'undici'));
      candidates.push(path.join(exeDir, '..', 'resources', 'app', 'node_modules', 'undici'));
    } catch (e) {}
    if (process.env.ANTIGRAVITY_UNDICI_PATH) candidates.push(process.env.ANTIGRAVITY_UNDICI_PATH);
    const lad = process.env.LOCALAPPDATA || '';
    if (lad) {
      candidates.push(path.join(lad, 'Programs', 'Antigravity IDE', 'resources', 'app', 'node_modules', 'undici'));
      candidates.push(path.join(lad, 'Programs', 'antigravity', 'resources', 'app', 'node_modules', 'undici'));
    }
    let undici = null;
    for (const dir of candidates) {
      try {
        if (dir && fs.existsSync(path.join(dir, 'package.json'))) { undici = require(dir); break; }
      } catch (e) {}
    }
    if (!undici) { try { undici = require('undici'); } catch (e) {} }
    if (undici && undici.setGlobalDispatcher) {
      if (undici.EnvHttpProxyAgent) undici.setGlobalDispatcher(new undici.EnvHttpProxyAgent());
      else if (undici.ProxyAgent) undici.setGlobalDispatcher(new undici.ProxyAgent(PROXY));
    }
  }
} catch (e) {}

// ---- 层 2/3：CONNECT 隧道 fetch 兜底 ----
if (PROXY && typeof globalThis.fetch === 'function' && !globalThis.__AGS_PROXY_FETCH__) {
  const http = require('http');
  const https = require('https');
  const tls = require('tls');
  const origFetch = globalThis.fetch.bind(globalThis);
  const CONNECT_TIMEOUT_MS = 15000;
  const REQUEST_TIMEOUT_MS = 120000;

  function makeAbortError(signal) {
    if (signal && signal.reason instanceof Error) return signal.reason;
    const err = new Error('The operation was aborted');
    err.name = 'AbortError';
    return err;
  }

  async function normalizeBody(body) {
    if (body == null) return null;
    if (Buffer.isBuffer(body)) return body;
    if (typeof body === 'string') return Buffer.from(body);
    if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
    if (body instanceof ArrayBuffer) return Buffer.from(new Uint8Array(body));
    if (typeof body === 'object' && body.constructor && body.constructor.name === 'URLSearchParams') {
      return Buffer.from(body.toString());
    }
    if (typeof body.arrayBuffer === 'function') {
      return Buffer.from(await body.arrayBuffer());
    }
    return Buffer.from(String(body));
  }

  async function proxyFetch(urlStr, init, redirects) {
    const signal = init && init.signal;
    if (signal && signal.aborted) {
      throw makeAbortError(signal);
    }

    let u;
    try { u = new URL(urlStr); } catch (e) { throw e; }
    if (bypass(u.hostname)) {
      return origFetch(urlStr, init);
    }

    let pu;
    try { pu = new URL(PROXY); } catch (e) { throw e; }
    const port = u.port || (u.protocol === 'https:' ? 443 : 80);
    const pport = pu.port || 80;
    const method = String((init && init.method) || 'GET').toUpperCase();
    const bodyBuf = (method === 'GET' || method === 'HEAD')
      ? null
      : await normalizeBody(init && init.body);

    return new Promise((resolve, reject) => {
      let settled = false;
      let creq = null;
      let req = null;
      let rawSock = null;
      let tlsSock = null;

      function cleanupListeners() {
        if (signal) {
          try { signal.removeEventListener('abort', onAbort); } catch (e) {}
        }
      }
      function destroyAll() {
        for (const obj of [req, creq, tlsSock, rawSock]) {
          if (obj && typeof obj.destroy === 'function') {
            try { obj.destroy(); } catch (e) {}
          }
        }
      }
      function fail(err) {
        if (settled) return;
        settled = true;
        cleanupListeners();
        destroyAll();
        reject(err);
      }
      function done(val) {
        if (settled) return;
        settled = true;
        cleanupListeners();
        resolve(val);
      }
      function onAbort() {
        fail(makeAbortError(signal));
      }

      if (signal) {
        if (signal.aborted) return fail(makeAbortError(signal));
        signal.addEventListener('abort', onAbort, { once: true });
      }

      const copt = {
        host: pu.hostname,
        port: pport,
        method: 'CONNECT',
        path: u.hostname + ':' + port,
        headers: { Host: u.hostname + ':' + port }
      };
      creq = http.request(copt);
      creq.setTimeout(CONNECT_TIMEOUT_MS, () => {
        fail(new Error('proxy CONNECT timeout'));
      });
      creq.once('connect', (pres, raw) => {
        if (settled) {
          try { raw.destroy(); } catch (e) {}
          return;
        }
        rawSock = raw;
        if (pres.statusCode !== 200) {
          return fail(new Error('proxy CONNECT ' + pres.statusCode));
        }
        let sock = raw;
        if (u.protocol === 'https:') {
          sock = tls.connect({ socket: raw, servername: u.hostname });
          tlsSock = sock;
          sock.once('error', fail);
        } else {
          raw.once('error', fail);
        }

        const headers = {};
        try {
          const ih = new Headers((init && init.headers) || {});
          ih.forEach((v, k) => { headers[k] = v; });
        } catch (e) {}
        delete headers['content-length'];
        delete headers['Content-Length'];
        headers['Host'] = u.host;
        headers['Accept-Encoding'] = 'identity'; // 避免拿到 gzip 后无法解码
        if (!headers['user-agent'] && !headers['User-Agent']) {
          headers['User-Agent'] = 'Mozilla/5.0';
        }
        if (bodyBuf !== null) {
          headers['Content-Length'] = String(bodyBuf.length);
        }

        // 使用一次性 Agent 绑定已建立的隧道 socket，避免 Node 在 agent:false 时忽略 createConnection 并触发本机 DNS 解析
        const mod = (u.protocol === 'https:' ? https : http);
        const tunnelAgent = new mod.Agent({ keepAlive: false });
        tunnelAgent.createConnection = () => sock;

        req = mod.request({
          hostname: u.hostname,
          port,
          method,
          path: u.pathname + u.search,
          headers,
          agent: tunnelAgent
        }, (res) => {
          const chunks = [];
          res.on('data', c => chunks.push(c));
          res.on('error', fail);
          res.on('end', () => {
            if (settled) return;
            const status = res.statusCode || 0;
            if ([301, 302, 303, 307, 308].indexOf(status) >= 0 && res.headers.location && (redirects || 0) < 5) {
              let nextUrl;
              try { nextUrl = new URL(res.headers.location, u); } catch (e) { return fail(e); }
              const nextHeaders = new Headers((init && init.headers) || {});
              // 跨源重定向强制剥离敏感凭证头，防止 Authorization/Cookie 泄露给第三方
              if (nextUrl.origin !== u.origin) {
                nextHeaders.delete('authorization');
                nextHeaders.delete('cookie');
                nextHeaders.delete('proxy-authorization');
              }
              const nextInit = Object.assign({}, init || {}, { headers: nextHeaders });
              if (status === 303 || ((status === 301 || status === 302) && method === 'POST')) {
                nextInit.method = 'GET';
                delete nextInit.body;
                nextHeaders.delete('content-length');
                nextHeaders.delete('content-type');
              }
              const nextStr = nextUrl.toString();
              // 重定向到回环/内网地址（如 OAuth 本地回调）时走直连，不再送进代理
              if (bypass(nextUrl.hostname)) {
                return done(origFetch(nextStr, nextInit));
              }
              return done(proxyFetch(nextStr, nextInit, (redirects || 0) + 1));
            }
            const out = Buffer.concat(chunks);
            const h = new Headers();
            for (const k of Object.keys(res.headers)) {
              if (k === 'content-encoding' || k === 'content-length' || k === 'transfer-encoding') continue;
              const v = res.headers[k];
              try { if (Array.isArray(v)) v.forEach(x => h.append(k, x)); else h.append(k, v); } catch (e) {}
            }
            try { done(new Response(out, { status, statusText: res.statusMessage, headers: h })); }
            catch (e) { fail(e); }
          });
        });
        req.setTimeout(REQUEST_TIMEOUT_MS, () => {
          fail(new Error('proxy request timeout'));
        });
        req.once('error', fail);
        if (bodyBuf && bodyBuf.length) req.write(bodyBuf);
        req.end();
      });
      creq.once('error', fail);
      creq.end();
    });
  }

  globalThis.fetch = function (input, init) {
    let url;
    try {
      url = typeof input === 'string' ? input : (input && input.url) || String(input);
      const u = new URL(url);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return origFetch(input, init);
      if (bypass(u.hostname)) return origFetch(input, init);

      const merged = Object.assign({}, init || {});
      if (input && typeof input === 'object' && input.url) {
        if (!merged.method && input.method) merged.method = input.method;
        if (!merged.headers && input.headers) merged.headers = input.headers;
        if (!merged.signal && input.signal) merged.signal = input.signal;
        const m = String(merged.method || 'GET').toUpperCase();
        if (merged.body === undefined && m !== 'GET' && m !== 'HEAD' && input.body != null && typeof input.arrayBuffer === 'function') {
          const cloned = typeof input.clone === 'function' ? input.clone() : input;
          return cloned.arrayBuffer().then(ab => {
            merged.body = Buffer.from(ab);
            return proxyFetch(url, merged, 0);
          });
        }
      }
      return proxyFetch(url, merged, 0);
    } catch (e) {
      return origFetch(input, init);
    }
  };
  Object.defineProperty(globalThis, '__AGS_PROXY_FETCH__', { value: true, configurable: true });
}

try { require('fs').appendFileSync(
  (process.env.TEMP || process.env.LOCALAPPDATA || '.') + '\\ags_proxy_bootstrap.log',
  new Date().toISOString() + ' loaded proxy=' + (PROXY || 'NONE') + ' fetchPatched=' + !!globalThis.__AGS_PROXY_FETCH__ + '\n'
); } catch (e) {}
