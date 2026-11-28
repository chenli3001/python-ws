#!/usr/bin/env node
// Node port of app.py: the same HTTP surface (the front page and the
// subscription endpoint), the same VLESS / Trojan / Shadowsocks proxying over
// WebSocket, and the same optional Nezha agent and keep-alive side tasks.
// The only change in how it runs: the port comes from the Prisma Compute
// service declaration instead of the environment.

import { createServer } from 'node:http';
import net from 'node:net';
import dns from 'node:dns';
import { createHash } from 'node:crypto';
import { readFile, writeFile, chmod, unlink } from 'node:fs/promises';
import { exec } from 'node:child_process';
import { WebSocketServer, WebSocket } from 'ws';
import service from './service.mjs';

// Optional operational knobs. Each one has the app's original default, and on
// Prisma Compute the app simply runs with those defaults when unset.
const UUID = process.env.UUID || '7bd180e8-1142-4387-93f5-03e8d750a896';   // 节点UUID
const NEZHA_SERVER = process.env.NEZHA_SERVER || '';    // 哪吒v0填写格式: nezha.xxx.com  哪吒v1填写格式: nezha.xxx.com:8008
const NEZHA_PORT = process.env.NEZHA_PORT || '';        // 哪吒v1请留空，哪吒v0 agent端口
const NEZHA_KEY = process.env.NEZHA_KEY || '';          // 哪吒v0或v1密钥，哪吒面板后台命令里获取
const DOMAIN = process.env.DOMAIN || '';                // 项目分配的域名或反代后的域名,不包含https://前缀,例如: domain.xxx.com
const SUB_PATH = process.env.SUB_PATH || 'sub';         // 节点订阅token
const NAME = process.env.NAME || '';                    // 节点名称
const WSPATH = process.env.WSPATH || UUID.slice(0, 8);  // 节点路径
const AUTO_ACCESS = (process.env.AUTO_ACCESS || '').toLowerCase() === 'true'; // 自动访问保活,默认关闭
const DEBUG = (process.env.DEBUG || '').toLowerCase() === 'true'; // 保持默认,调试使用

// The port the platform reserved for this service (also exported as PORT).
const PORT = service.port();

// 全局变量
let CurrentDomain = DOMAIN;
let CurrentPort = 443;
let Tls = 'tls';
let ISP = '';

// dns server
const BLOCKED_DOMAINS = [
  'speedtest.net', 'fast.com', 'speedtest.cn', 'speed.cloudflare.com', 'speedof.me',
  'testmy.net', 'bandwidth.place', 'speed.io', 'librespeed.org', 'speedcheck.org'
];

// 日志级别
const log = (level, message) => {
  if (level === 'DEBUG' && !DEBUG) return;
  console.log(`${new Date().toISOString().replace('T', ' ').replace('Z', '')} - ${level} - ${message}`);
};
const logInfo = (m) => log('INFO', m);
const logError = (m) => log('ERROR', m);

const CUUID = UUID.replace(/-/g, '');
const uuidBytes = Buffer.from(CUUID, 'hex');

function isBlockedDomain(host) {
  if (!host) return false;
  const hostLower = host.toLowerCase();
  return BLOCKED_DOMAINS.some(
    (blocked) => hostLower === blocked || hostLower.endsWith('.' + blocked)
  );
}

async function fetchWithTimeout(url, opts, timeoutMs) {
  return fetch(url, { ...opts, signal: AbortSignal.timeout(timeoutMs) });
}

async function getIsp() {
  try {
    const resp = await fetchWithTimeout(
      'https://api.ip.sb/geoip',
      { headers: { 'User-Agent': 'Mozilla/5.0' } },
      3000
    );
    if (resp.status === 200) {
      const data = await resp.json();
      ISP = `${data.country_code || ''}-${data.isp || ''}`.replace(/ /g, '_');
      return;
    }
  } catch {}

  try {
    const resp = await fetchWithTimeout(
      'http://ip-api.com/json',
      { headers: { 'User-Agent': 'Mozilla/5.0' } },
      3000
    );
    if (resp.status === 200) {
      const data = await resp.json();
      ISP = `${data.countryCode || ''}-${data.org || ''}`.replace(/ /g, '_');
      return;
    }
  } catch {}

  ISP = 'Unknown';
}

async function getIp() {
  if (!DOMAIN || DOMAIN === 'your-domain.com') {
    try {
      const resp = await fetchWithTimeout('https://api-ipv4.ip.sb/ip', {}, 5000);
      if (resp.status === 200) {
        const ip = (await resp.text()).trim();
        CurrentDomain = ip;
        Tls = 'none';
        CurrentPort = PORT;
        return;
      }
    } catch (e) {
      logError(`Failed to get IP: ${e.message}`);
    }
    CurrentDomain = 'change-your-domain.com';
    Tls = 'tls';
    CurrentPort = 443;
  } else {
    CurrentDomain = DOMAIN;
    Tls = 'tls';
    CurrentPort = 443;
  }
}

function withTimeout(promise, ms) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), ms)),
  ]);
}

async function resolveHost(host) {
  if (net.isIP(host)) return host;

  try {
    const address = await withTimeout(dns.promises.lookup(host, { family: 4 }), 3000);
    return address.address;
  } catch {}

  try {
    const resp = await fetchWithTimeout(
      `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`,
      {},
      2000
    );
    if (resp.status === 200) {
      const data = await resp.json();
      for (const answer of data.Answer || []) {
        if (answer.type === 1) return answer.data;
      }
    }
  } catch {}

  throw new Error('Unable to resolve target hostname');
}

function connectTcp(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port });
    let settled = false;
    if (timeoutMs) socket.setTimeout(timeoutMs);
    socket.once('timeout', () => {
      socket.destroy();
      if (!settled) { settled = true; reject(new Error('connect timeout')); }
    });
    socket.once('error', (e) => {
      if (!settled) { settled = true; reject(e); }
    });
    socket.once('connect', () => {
      socket.setTimeout(0);
      if (!settled) { settled = true; resolve(socket); }
    });
  });
}

// Bidirectional WebSocket <-> TCP forwarding, torn down when either side ends.
function pipe(ws, socket) {
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    try { ws.close(); } catch {}
    socket.destroy();
  };
  ws.on('message', (data) => {
    if (!closed) socket.write(data);
  });
  ws.on('close', close);
  ws.on('error', close);
  socket.on('data', (chunk) => {
    if (!closed && ws.readyState === WebSocket.OPEN) ws.send(chunk);
  });
  socket.on('close', close);
  socket.on('error', close);
}

function firstMessage(ws, timeoutMs) {
  return new Promise((resolve) => {
    const onMessage = (data, isBinary) => done({ data, isBinary });
    const timer = setTimeout(() => done(null), timeoutMs);
    function done(value) {
      clearTimeout(timer);
      ws.off('message', onMessage);
      resolve(value);
    }
    ws.on('message', onMessage);
  });
}

function ipv6Host(msg, offset) {
  const groups = [];
  for (let j = offset; j < offset + 16; j += 2) {
    groups.push(((msg[j] << 8) + msg[j + 1]).toString(16).padStart(4, '0'));
  }
  return groups.join(':');
}

// 处理VLS协议
async function handleVless(ws, msg) {
  try {
    if (msg.length < 18 || msg[0] !== 0) return false;

    // 验证UUID
    if (!msg.subarray(1, 17).equals(uuidBytes)) return false;

    let i = msg[17] + 19;
    if (i + 3 > msg.length) return false;

    const port = msg.readUInt16BE(i);
    i += 2;
    const atyp = msg[i];
    i += 1;

    // 解析地址
    let host = '';
    if (atyp === 1) { // IPv4
      if (i + 4 > msg.length) return false;
      host = [...msg.subarray(i, i + 4)].join('.');
      i += 4;
    } else if (atyp === 2) { // 域名
      if (i >= msg.length) return false;
      const hostLen = msg[i];
      i += 1;
      if (i + hostLen > msg.length) return false;
      host = msg.subarray(i, i + hostLen).toString();
      i += hostLen;
    } else if (atyp === 3) { // IPv6
      if (i + 16 > msg.length) return false;
      host = ipv6Host(msg, i);
      i += 16;
    } else {
      return false;
    }

    if (isBlockedDomain(host)) {
      ws.close();
      return false;
    }

    ws.send(Buffer.from([0, 0]));

    const resolvedHost = await resolveHost(host);

    try {
      const socket = await connectTcp(resolvedHost, port, 8000);

      // 发送剩余数据
      if (i < msg.length) socket.write(msg.subarray(i));

      pipe(ws, socket);
    } catch (e) {
      if (DEBUG) logError(`Connection error: ${e.message}`);
    }

    return true;
  } catch (e) {
    if (DEBUG) logError(`VLESS handler error: ${e}`);
    return false;
  }
}

// 处理Tro协议
async function handleTrojan(ws, msg) {
  try {
    if (msg.length < 58) return false;

    const receivedHashHex = msg.subarray(0, 56).toString('ascii');

    // 验证密码 - 支持标准UUID和无短横线UUID
    const expectedHashHex1 = createHash('sha224').update(CUUID).digest('hex');
    const expectedHashHex2 = createHash('sha224').update(UUID).digest('hex');

    // 检查是否匹配任一UUID格式
    if (receivedHashHex !== expectedHashHex1 && receivedHashHex !== expectedHashHex2) {
      return false;
    }

    let offset = 56;
    if (msg.subarray(offset, offset + 2).toString('latin1') === '\r\n') offset += 2;

    const cmd = msg[offset];
    if (cmd !== 1) return false;
    offset += 1;

    const atyp = msg[offset];
    offset += 1;

    // 解析地址
    let host = '';
    if (atyp === 1) { // IPv4
      host = [...msg.subarray(offset, offset + 4)].join('.');
      offset += 4;
    } else if (atyp === 3) { // 域名
      const hostLen = msg[offset];
      offset += 1;
      host = msg.subarray(offset, offset + hostLen).toString();
      offset += hostLen;
    } else if (atyp === 4) { // IPv6
      host = ipv6Host(msg, offset);
      offset += 16;
    } else {
      return false;
    }

    const port = msg.readUInt16BE(offset);
    offset += 2;

    if (msg.subarray(offset, offset + 2).toString('latin1') === '\r\n') offset += 2;

    if (isBlockedDomain(host)) {
      ws.close();
      return false;
    }

    // 连接目标
    const resolvedHost = await resolveHost(host);

    try {
      const socket = await connectTcp(resolvedHost, port, 0);

      if (offset < msg.length) socket.write(msg.subarray(offset));

      pipe(ws, socket);
    } catch (e) {
      if (DEBUG) logError(`Connection error: ${e.message}`);
    }

    return true;
  } catch (e) {
    if (DEBUG) logError(`Tro handler error: ${e}`);
    return false;
  }
}

// 处理ss协议
async function handleShadowsocks(ws, msg) {
  try {
    if (msg.length < 7) return false;

    let offset = 0;
    const atyp = msg[0];
    offset += 1;

    // 解析地址
    let host = '';
    if (atyp === 1) { // IPv4
      if (offset + 4 > msg.length) return false;
      host = [...msg.subarray(offset, offset + 4)].join('.');
      offset += 4;
    } else if (atyp === 3) { // 域名
      if (offset >= msg.length) return false;
      const hostLen = msg[offset];
      offset += 1;
      if (offset + hostLen > msg.length) return false;
      host = msg.subarray(offset, offset + hostLen).toString();
      offset += hostLen;
    } else if (atyp === 4) { // IPv6
      if (offset + 16 > msg.length) return false;
      host = ipv6Host(msg, offset);
      offset += 16;
    } else {
      return false;
    }

    if (offset + 2 > msg.length) return false;
    const port = msg.readUInt16BE(offset);
    offset += 2;

    if (isBlockedDomain(host)) {
      ws.close();
      return false;
    }

    // 连接目标
    const resolvedHost = await resolveHost(host);

    try {
      const socket = await connectTcp(resolvedHost, port, 0);

      if (offset < msg.length) socket.write(msg.subarray(offset));

      pipe(ws, socket);
    } catch (e) {
      if (DEBUG) logError(`Connection error: ${e.message}`);
    }

    return true;
  } catch (e) {
    if (DEBUG) logError(`Shadowsocks handler error: ${e}`);
    return false;
  }
}

const wss = new WebSocketServer({ noServer: true });

wss.on('connection', async (ws) => {
  try {
    const first = await firstMessage(ws, 5000);
    if (!first || !first.isBinary) {
      ws.close();
      return;
    }

    const msg = Buffer.isBuffer(first.data) ? first.data : Buffer.from(first.data);

    // 尝试VLS
    if (msg.length > 17 && msg[0] === 0) {
      if (await handleVless(ws, msg)) return;
    }

    // 尝试Tro
    if (msg.length >= 58) {
      if (await handleTrojan(ws, msg)) return;
    }

    // 尝试ss
    if (msg.length > 0 && (msg[0] === 1 || msg[0] === 3 || msg[0] === 4)) {
      if (await handleShadowsocks(ws, msg)) return;
    }

    ws.close();
  } catch (e) {
    if (DEBUG) logError(`WebSocket handler error: ${e}`);
    try { ws.close(); } catch {}
  }
});

async function httpHandler(req, res) {
  const pathname = new URL(req.url, 'http://localhost').pathname;

  if (req.method === 'GET' && pathname === '/') {
    try {
      const content = await readFile(new URL('./index.html', import.meta.url), 'utf-8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(content);
    } catch {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('Hello world!');
    }
    return;
  }

  if (req.method === 'GET' && pathname === `/${SUB_PATH}`) {
    await getIsp();
    await getIp();

    const namePart = NAME ? `${NAME}-${ISP}` : ISP;
    const tlsParam = Tls === 'tls' ? 'tls' : 'none';
    const ssTlsParam = Tls === 'tls' ? 'tls;' : '';

    // 生成配置链接
    const vlessUrl = `vless://${UUID}@${CurrentDomain}:${CurrentPort}?encryption=none&security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=ws&host=${CurrentDomain}&path=%2F${WSPATH}#${namePart}`;
    const trojanUrl = `trojan://${UUID}@${CurrentDomain}:${CurrentPort}?security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=ws&host=${CurrentDomain}&path=%2F${WSPATH}#${namePart}`;

    const ssMethodPassword = Buffer.from(`none:${UUID}`).toString('base64');
    const ssUrl = `ss://${ssMethodPassword}@${CurrentDomain}:${CurrentPort}?plugin=v2ray-plugin;mode%3Dwebsocket;host%3D${CurrentDomain};path%3D%2F${WSPATH};${ssTlsParam}sni%3D${CurrentDomain};skip-cert-verify%3Dtrue;mux%3D0#${namePart}`;

    const subscription = `${vlessUrl}\n${trojanUrl}\n${ssUrl}`;
    const base64Content = Buffer.from(subscription).toString('base64');

    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(base64Content + '\n');
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not Found\n');
}

function getDownloadUrl() {
  const arch = process.arch;

  if (arch.includes('arm') || arch.includes('aarch64')) {
    return NEZHA_PORT ? 'https://arm64.eooce.com/agent' : 'https://arm64.eooce.com/v1';
  }
  return NEZHA_PORT ? 'https://amd64.eooce.com/agent' : 'https://amd64.eooce.com/v1';
}

async function downloadFile() {
  if (!NEZHA_SERVER && !NEZHA_KEY) return;

  try {
    const resp = await fetch(getDownloadUrl());
    if (resp.status === 200) {
      const content = Buffer.from(await resp.arrayBuffer());
      await writeFile('npm', content);
      await chmod('npm', 0o755);
      logInfo('✅ npm downloaded successfully');
    }
  } catch (e) {
    logError(`Download failed: ${e.message}`);
  }
}

async function runNezha() {
  try {
    const stdout = await new Promise((resolve, reject) =>
      exec('ps aux', (err, out) => (err ? reject(err) : resolve(out)))
    );
    if (stdout.includes('./npm') && stdout.includes('[n]pm')) {
      logInfo('npm is already running, skip...');
      return;
    }
  } catch {}

  // 等待文件下载完成
  await downloadFile();

  let command = '';
  const tlsPorts = ['443', '8443', '2096', '2087', '2083', '2053'];
  if (NEZHA_SERVER && NEZHA_PORT && NEZHA_KEY) {
    const nezhaTls = tlsPorts.includes(NEZHA_PORT) ? '--tls' : '';
    command = `nohup ./npm -s ${NEZHA_SERVER}:${NEZHA_PORT} -p ${NEZHA_KEY} ${nezhaTls} --disable-auto-update --report-delay 4 --skip-conn --skip-procs >/dev/null 2>&1 &`;
  } else if (NEZHA_SERVER && NEZHA_KEY) {
    if (!NEZHA_PORT) {
      const port = NEZHA_SERVER.includes(':') ? NEZHA_SERVER.split(':').pop() : '';
      const nzTls = tlsPorts.includes(port) ? 'true' : 'false';
      const config = `client_secret: ${NEZHA_KEY}
debug: false
disable_auto_update: true
disable_command_execute: false
disable_force_update: true
disable_nat: false
disable_send_query: false
gpu: false
insecure_tls: true
ip_report_period: 1800
report_delay: 4
server: ${NEZHA_SERVER}
skip_connection_count: true
skip_procs_count: true
temperature: false
tls: ${nzTls}
use_gitee_to_upgrade: false
use_ipv6_country_code: false
uuid: ${UUID}`;

      await writeFile('config.yaml', config);
    }

    command = 'nohup ./npm -c config.yaml >/dev/null 2>&1 &';
  } else {
    return;
  }

  try {
    exec(command, { shell: '/bin/bash' });
    logInfo('✅ nz started successfully');
  } catch (e) {
    logError(`Error running nz: ${e.message}`);
  }
}

async function addAccessTask() {
  if (!AUTO_ACCESS || !DOMAIN) return;

  const fullUrl = `https://${DOMAIN}/${SUB_PATH}`;
  try {
    await fetch('https://oooo.serv00.net/add-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: fullUrl }),
    });
    logInfo('Automatic Access Task added successfully');
  } catch {}
}

function cleanupFiles() {
  for (const file of ['npm', 'config.yaml']) {
    unlink(file).catch(() => {});
  }
}

// 启动服务
const server = createServer((req, res) => {
  httpHandler(req, res).catch((e) => {
    logError(`HTTP handler error: ${e.message}`);
    try {
      res.writeHead(500);
      res.end();
    } catch {}
  });
});

server.on('upgrade', (req, socket, head) => {
  const pathname = new URL(req.url, 'http://localhost').pathname;
  if (!pathname.includes(`/${WSPATH}`)) {
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});

server.listen(PORT, '0.0.0.0', () => {
  logInfo(`✅ server is running on port ${PORT}`);
});

runNezha();

const delayedCleanup = setTimeout(cleanupFiles, 180000);

addAccessTask();

process.on('SIGINT', () => {
  console.log('\nServer stopped by user');
  clearTimeout(delayedCleanup);
  cleanupFiles();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1000).unref();
});
