const path = require('path');
const fs = require('fs');
const http = require('http');
const zlib = require('zlib');
const { Proxy } = require('http-mitm-proxy');
const { WebSocketServer } = require('ws');

const PORT = parseInt(process.env.PROXY_PORT, 10) || 8080;
const UI_PORT = parseInt(process.env.UI_PORT, 10) || 9090;
const LOG_BODIES = process.env.LOG_BODIES !== '0';
const MAX_BODY_PREVIEW = parseInt(process.env.MAX_BODY_PREVIEW, 10) || 20000;
const MAX_HISTORY = parseInt(process.env.MAX_HISTORY, 10) || 1000;
const OPEN_BROWSER = process.env.OPEN_BROWSER !== '0';

const LOG_DIR = path.join(__dirname, 'logs');
const LOG_FILE = path.join(LOG_DIR, 'requests.log');
fs.mkdirSync(LOG_DIR, { recursive: true });
const logStream = fs.createWriteStream(LOG_FILE, { flags: 'a' });

function isTextual(contentType) {
  return !!contentType && /json|text|xml|javascript|x-www-form-urlencoded|html/i.test(contentType);
}

function bodyPreview(buffer, contentType) {
  if (!buffer || buffer.length === 0) return { size: 0 };
  if (!isTextual(contentType)) return { size: buffer.length, binary: true };
  const text = buffer.toString('utf8');
  const truncated = text.length > MAX_BODY_PREVIEW;
  return {
    size: buffer.length,
    text: truncated ? `${text.slice(0, MAX_BODY_PREVIEW)}... [truncado, total ${text.length} chars]` : text
  };
}

function decompressBody(buffer, contentEncoding) {
  if (!buffer || buffer.length === 0) return buffer;
  const enc = (contentEncoding || '').toLowerCase();
  // Proxy.gunzip (middleware da lib) remove o header content-encoding assim que
  // o onResponse dela roda - como isso acontece antes do nosso onResponse no modo
  // intercept (que le os bytes brutos, sem passar pelo filtro de descompressao dela),
  // o header pode chegar vazio mesmo com o corpo ainda comprimido. Por isso conferimos
  // os magic bytes tambem, nao so o header.
  const looksGzip = buffer.length > 2 && buffer[0] === 0x1f && buffer[1] === 0x8b;
  const looksZlib = buffer.length > 2 && buffer[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(buffer[1]);
  try {
    if (enc === 'gzip' || looksGzip) return zlib.gunzipSync(buffer);
    if (enc === 'br') return zlib.brotliDecompressSync(buffer);
    if (enc === 'deflate' || looksZlib) return zlib.inflateSync(buffer);
  } catch {
    // corpo corrompido/incompleto: segue com os bytes originais
  }
  return buffer;
}

function headersToText(headers) {
  return Object.entries(headers || {})
    .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`)
    .join('\n');
}

function parseHeadersText(text) {
  const headers = {};
  if (!text) return headers;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim();
    const value = line.slice(idx + 1).trim();
    if (key) headers[key.toLowerCase()] = value;
  }
  return headers;
}

function colorStatus(status) {
  if (!status) return status;
  if (status >= 500) return `\x1b[31m${status}\x1b[0m`;
  if (status >= 400) return `\x1b[33m${status}\x1b[0m`;
  if (status >= 300) return `\x1b[36m${status}\x1b[0m`;
  return `\x1b[32m${status}\x1b[0m`;
}

// ---- Dashboard: historico em memoria + broadcast via WebSocket ----
const history = [];
let nextId = 1;
const wsClients = new Set();

function broadcast(message) {
  const payload = JSON.stringify(message);
  for (const client of wsClients) {
    if (client.readyState === client.OPEN) client.send(payload);
  }
}

function pushEntry(entry) {
  history.push(entry);
  if (history.length > MAX_HISTORY) history.shift();
  broadcast({ type: 'entry', data: entry });
}

function finalizeLog(entry) {
  logStream.write(`${JSON.stringify(entry)}\n`);
  console.log(
    `[${entry.timestamp}] ${entry.method} ${entry.url} -> ${colorStatus(entry.statusCode)} (${entry.responseBody ? entry.responseBody.size : 0} bytes)`
  );
  pushEntry(entry);
}

// ---- Modo de interceptacao (estilo Burp): pausa requests/responses para edicao manual ----
let interceptEnabled = false;
const pendingIntercepts = new Map(); // interceptId -> { resolve }
let nextInterceptId = 1;

// ---- Escopo: limita a pausa a hosts especificos (*.dominio.com ou host exato) ----
let interceptScope = { mode: 'all', domains: [] };

function hostMatchesPattern(host, pattern) {
  const h = (host || '').split(':')[0].toLowerCase();
  const p = (pattern || '').trim().toLowerCase();
  if (!p) return false;
  if (p.startsWith('*.')) {
    const base = p.slice(2);
    return h === base || h.endsWith(`.${base}`);
  }
  return h === p;
}

function isInScope(host) {
  if (interceptScope.mode !== 'specific') return true;
  return interceptScope.domains.some((pattern) => hostMatchesPattern(host, pattern));
}

function setScope(mode, domains) {
  interceptScope = {
    mode: mode === 'specific' ? 'specific' : 'all',
    domains: Array.isArray(domains) ? domains.filter((d) => typeof d === 'string' && d.trim()) : []
  };
  broadcast({ type: 'scope-state', scope: interceptScope });
}

function waitForRelease(kind, meta) {
  return new Promise((resolve) => {
    const interceptId = nextInterceptId++;
    pendingIntercepts.set(interceptId, { resolve });
    broadcast({ type: 'intercept-add', data: { interceptId, kind, ...meta } });
  });
}

function releaseIntercept(interceptId, action, edited) {
  const item = pendingIntercepts.get(interceptId);
  if (!item) return;
  pendingIntercepts.delete(interceptId);
  broadcast({ type: 'intercept-remove', data: { interceptId } });
  item.resolve({ action, edited });
}

function setIntercept(enabled) {
  interceptEnabled = enabled;
  broadcast({ type: 'intercept-state', enabled });
}

const DASHBOARD_HTML = fs.readFileSync(path.join(__dirname, 'public', 'dashboard.html'), 'utf8');

const uiServer = http.createServer((req, res) => {
  if (req.method === 'GET' && (req.url === '/' || req.url === '/index.html')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(DASHBOARD_HTML);
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

const wss = new WebSocketServer({ server: uiServer });

wss.on('connection', (ws) => {
  wsClients.add(ws);
  ws.send(JSON.stringify({ type: 'init', data: history }));
  ws.send(JSON.stringify({ type: 'intercept-state', enabled: interceptEnabled }));
  ws.send(JSON.stringify({ type: 'scope-state', scope: interceptScope }));

  ws.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (msg.type === 'clear') {
      history.length = 0;
      broadcast({ type: 'cleared' });
    } else if (msg.type === 'set-intercept') {
      setIntercept(!!msg.enabled);
    } else if (msg.type === 'set-scope') {
      setScope(msg.mode, msg.domains);
    } else if (msg.type === 'intercept-release') {
      releaseIntercept(msg.interceptId, msg.action, msg.edited || null);
    }
  });

  ws.on('close', () => wsClients.delete(ws));
});

uiServer.listen(UI_PORT, () => {
  console.log(`Dashboard: http://127.0.0.1:${UI_PORT}`);
  if (OPEN_BROWSER) {
    import('open')
      .then(({ default: open }) => open(`http://127.0.0.1:${UI_PORT}`))
      .catch(() => {});
  }
});

// ---- Proxy MITM ----
const proxy = new Proxy();

proxy.use(Proxy.gunzip);

proxy.onError((ctx, err, errorKind) => {
  const url = ctx && ctx.clientToProxyRequest ? ctx.clientToProxyRequest.url : '';
  console.error(`[ERRO] ${errorKind || ''} ${url || ''}: ${err.message}`);
});

proxy.onRequest((ctx, callback) => {
  const req = ctx.clientToProxyRequest;
  const host = req.headers.host || '';
  const fullUrl = `${ctx.isSSL ? 'https' : 'http'}://${host}${req.url}`;

  ctx.__log = {
    id: nextId++,
    timestamp: new Date().toISOString(),
    startTime: Date.now(),
    method: req.method,
    url: fullUrl,
    requestHeaders: req.headers
  };
  ctx.__intercepted = interceptEnabled && isInScope(host);

  const chunks = [];
  ctx.onRequestData((ctx, chunk, callback) => {
    chunks.push(chunk);
    // No modo intercept, o corpo e' retido (nao forwardado em tempo real)
    // para que possa ser totalmente substituido antes de chegar no servidor.
    return callback(null, ctx.__intercepted ? null : chunk);
  });

  ctx.onRequestEnd((ctx, callback) => {
    const body = Buffer.concat(chunks);
    ctx.__log.requestBody = LOG_BODIES ? bodyPreview(body, req.headers['content-type']) : { size: body.length };

    if (!ctx.__intercepted) {
      return callback();
    }

    (async () => {
      try {
        const isBinary = !isTextual(req.headers['content-type']);
        const { action, edited } = await waitForRelease('request', {
          id: ctx.__log.id,
          method: req.method,
          path: req.url,
          host,
          headersText: headersToText(ctx.__log.requestHeaders),
          bodyText: isBinary ? null : body.toString('utf8'),
          bodySize: body.length,
          isBinary
        });

        if (action === 'drop') {
          ctx.proxyToServerRequest.destroy();
          ctx.proxyToClientResponse.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' });
          ctx.proxyToClientResponse.end('Bloqueado pelo interceptador');
          ctx.__log.statusCode = 0;
          ctx.__log.responseBody = { size: 0, dropped: true };
          ctx.__log.durationMs = Date.now() - ctx.__log.startTime;
          delete ctx.__log.startTime;
          finalizeLog(ctx.__log);
          return;
        }

        let finalBody = body;
        if (edited) {
          if (edited.method) ctx.proxyToServerRequest.method = edited.method;
          if (typeof edited.path === 'string' && edited.path) ctx.proxyToServerRequest.path = edited.path;

          for (const name of Object.keys(ctx.__log.requestHeaders)) {
            try { ctx.proxyToServerRequest.removeHeader(name); } catch {}
          }
          const newHeaders = parseHeadersText(edited.headersText);
          for (const [name, value] of Object.entries(newHeaders)) {
            try { ctx.proxyToServerRequest.setHeader(name, value); } catch {}
          }

          if (!isBinary && typeof edited.bodyText === 'string') {
            finalBody = Buffer.from(edited.bodyText, 'utf8');
          }
        }

        if (finalBody.length > 0) {
          ctx.proxyToServerRequest.removeHeader('transfer-encoding');
          ctx.proxyToServerRequest.setHeader('content-length', finalBody.length);
          ctx.proxyToServerRequest.write(finalBody);
        } else {
          ctx.proxyToServerRequest.removeHeader('content-length');
          ctx.proxyToServerRequest.removeHeader('transfer-encoding');
        }

        return callback();
      } catch (err) {
        console.error('[ERRO] falha ao interceptar requisicao:', err.message);
        return callback();
      }
    })();
  });

  return callback();
});

proxy.onResponse((ctx, callback) => {
  const res = ctx.serverToProxyResponse;

  if (!ctx.__intercepted) {
    const chunks = [];

    ctx.onResponseData((ctx, chunk, callback) => {
      chunks.push(chunk);
      return callback(null, chunk);
    });

    ctx.onResponseEnd((ctx, callback) => {
      const body = Buffer.concat(chunks);
      const contentType = res.headers['content-type'];

      ctx.__log.statusCode = res.statusCode;
      ctx.__log.responseHeaders = res.headers;
      ctx.__log.responseBody = LOG_BODIES ? bodyPreview(body, contentType) : { size: body.length };
      ctx.__log.durationMs = Date.now() - ctx.__log.startTime;
      delete ctx.__log.startTime;

      finalizeLog(ctx.__log);

      return callback();
    });

    return callback();
  }

  // Modo intercept: assume controle manual total da resposta (sem passar
  // pelo pipeline normal da lib), para poder editar status/headers/body
  // antes de qualquer byte ser enviado ao cliente.
  const chunks = [];
  res.on('data', (c) => chunks.push(c));
  res.on('end', async () => {
    try {
      const rawBody = Buffer.concat(chunks);
      const contentEncoding = (res.headers['content-encoding'] || '').toLowerCase();
      const decoded = decompressBody(rawBody, contentEncoding);
      const isBinary = !isTextual(res.headers['content-type']);

      const { action, edited } = await waitForRelease('response', {
        id: ctx.__log.id,
        method: ctx.__log.method,
        url: ctx.__log.url,
        statusCode: res.statusCode,
        headersText: headersToText(res.headers),
        bodyText: isBinary ? null : decoded.toString('utf8'),
        bodySize: decoded.length,
        isBinary
      });

      if (action === 'drop') {
        ctx.proxyToClientResponse.destroy();
        ctx.__log.statusCode = res.statusCode;
        ctx.__log.responseHeaders = res.headers;
        ctx.__log.responseBody = { size: decoded.length, dropped: true };
        ctx.__log.durationMs = Date.now() - ctx.__log.startTime;
        delete ctx.__log.startTime;
        finalizeLog(ctx.__log);
        return;
      }

      let finalStatus = res.statusCode;
      let finalHeaders = { ...res.headers };
      let finalBody = decoded;

      if (edited) {
        if (edited.statusCode) finalStatus = parseInt(edited.statusCode, 10) || res.statusCode;
        finalHeaders = parseHeadersText(edited.headersText);
        if (!isBinary && typeof edited.bodyText === 'string') {
          finalBody = Buffer.from(edited.bodyText, 'utf8');
        }
      }

      delete finalHeaders['content-encoding'];
      delete finalHeaders['transfer-encoding'];
      if (finalBody.length > 0) {
        finalHeaders['content-length'] = String(finalBody.length);
      } else {
        delete finalHeaders['content-length'];
      }

      ctx.proxyToClientResponse.writeHead(finalStatus, Proxy.filterAndCanonizeHeaders(finalHeaders));
      ctx.proxyToClientResponse.end(finalBody);

      ctx.__log.statusCode = finalStatus;
      ctx.__log.responseHeaders = finalHeaders;
      ctx.__log.responseBody = LOG_BODIES ? bodyPreview(finalBody, finalHeaders['content-type']) : { size: finalBody.length };
      ctx.__log.durationMs = Date.now() - ctx.__log.startTime;
      delete ctx.__log.startTime;

      finalizeLog(ctx.__log);
    } catch (err) {
      console.error('[ERRO] falha ao interceptar resposta:', err.message);
      try { ctx.proxyToClientResponse.destroy(); } catch {}
    }
  });
  res.resume();

  // Nao chamamos callback(): assumimos controle manual do writeHead/end,
  // contornando o pipeline padrao da lib (que escreveria os headers antes
  // do corpo estar disponivel para edicao).
});

const SSL_CA_DIR = path.join(__dirname, '.http-mitm-proxy');

proxy.listen({ port: PORT, host: '0.0.0.0', sslCaDir: SSL_CA_DIR }, () => {
  const caPath = path.join(SSL_CA_DIR, 'certs', 'ca.pem');
  console.log(`Proxy MITM rodando em 127.0.0.1:${PORT}`);
  console.log(`Logs sendo gravados em: ${LOG_FILE}`);
  console.log('');
  console.log('Para interceptar HTTPS, instale o certificado raiz (CA) gerado em:');
  console.log(`  ${caPath}`);
  console.log('No Windows: clique duas vezes no ca.pem -> Instalar Certificado -> Computador Local -> "Autoridades de Certificação Raiz Confiáveis".');
  console.log('');
  console.log(`Configure o proxy do sistema/navegador para 127.0.0.1:${PORT} (HTTP e HTTPS).`);
});

process.on('SIGINT', () => {
  console.log('\nEncerrando proxy...');
  logStream.end(() => process.exit(0));
});
