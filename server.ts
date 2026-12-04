import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import express, { type Request, type Response, type NextFunction } from 'express';
import { WebSocketServer, type WebSocket } from 'ws';

const PORT = Number(process.env.PORT) || 3000;
const SUPABASE_URL = 'https://fvhddrvzoewqoxknhnmk.supabase.co';
const SUPABASE_KEY = 'sb_publishable_galRM7oc6wGVyNk7aybZKQ_iq07TOyT';
const STATE_FILE = path.resolve(process.cwd(), '.maintenia-monitor-state.json');

type ProbeMethod = 'auto' | 'tcp' | 'http' | 'icmp' | 'heartbeat';
type ConnState = 'online' | 'offline' | 'inconnu';

interface CheckSample {
  ts: number;
  status: ConnState;
  latencyMs: number | null;
  detail: string;
  method: string;
}

interface MonitorEntry {
  equipmentId: string;
  orgId: string | null;
  label: string;
  target: string;
  method: ProbeMethod;
  port: number | null;
  intervalSec: number;
  heartbeatTimeoutSec: number;
  heartbeatToken: string;
  lastStatus: ConnState;
  lastLatencyMs: number | null;
  lastDetail: string;
  lastCheckedAt: number | null;
  lastHeartbeatAt: number | null;
  consecutiveFailures: number;
  history: CheckSample[];
}

interface AuthUser {
  id: string;
  email: string;
}

const monitors = new Map<string, MonitorEntry>();
const tokenCache = new Map<string, { user: AuthUser; exp: number }>();

function loadPersistedMonitors() {
  try {
    if (!fs.existsSync(STATE_FILE)) return;
    const raw = fs.readFileSync(STATE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Record<string, MonitorEntry>;
    Object.values(parsed || {}).forEach((item) => {
      if (item && item.equipmentId) {
        monitors.set(String(item.equipmentId), {
          ...item,
          equipmentId: String(item.equipmentId),
          history: Array.isArray(item.history) ? item.history.slice(-30) : [],
        });
      }
    });
  } catch {
    // Ignore corrupt cache file
  }
}

function savePersistedMonitors() {
  try {
    const obj: Record<string, MonitorEntry> = {};
    monitors.forEach((v, k) => {
      obj[k] = v;
    });
    fs.writeFileSync(STATE_FILE, JSON.stringify(obj, null, 2), 'utf8');
  } catch {
    // Ignore non-fatal disk errors
  }
}

loadPersistedMonitors();

function isBlockedHost(rawHost: string): boolean {
  const h = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true;
  if (
    h === 'localhost' ||
    h === '0.0.0.0' ||
    h === '::' ||
    h === '::1' ||
    h.startsWith('127.') ||
    h.startsWith('::ffff:127.') ||
    h.startsWith('169.254.') ||
    h.startsWith('::ffff:169.254.') ||
    h.startsWith('fe80:') ||
    h === 'metadata.google.internal' ||
    h === 'metadata.goog' ||
    h.endsWith('.internal')
  ) {
    return true;
  }
  return false;
}

function parseTargetInput(rawTarget: string, explicitPort?: number | null) {
  const trimmed = String(rawTarget || '').trim();
  if (!trimmed) return null;

  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
      if (isBlockedHost(u.hostname)) return null;
      const port =
        explicitPort && Number.isFinite(explicitPort)
          ? Number(explicitPort)
          : u.port
            ? Number(u.port)
            : u.protocol === 'https:'
              ? 443
              : 80;
      return {
        isUrl: true,
        url: u.toString(),
        host: u.hostname,
        port,
      };
    } catch {
      return null;
    }
  }

  let host = trimmed;
  let port = explicitPort && Number.isFinite(explicitPort) ? Number(explicitPort) : null;
  const hostPortMatch = trimmed.match(/^([a-zA-Z0-9._-]+):(\d{1,5})$/);
  if (hostPortMatch) {
    host = hostPortMatch[1];
    if (!port) port = Number(hostPortMatch[2]);
  }
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$/.test(host)) return null;
  if (isBlockedHost(host)) return null;
  if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) {
    port = null;
  }

  return {
    isUrl: false,
    url: `http://${host}${port ? ':' + port : ''}`,
    host,
    port,
  };
}

function probeTcp(
  host: string,
  port: number,
  timeoutMs = 4000
): Promise<{ ok: boolean; latencyMs: number | null; detail: string }> {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = net.createConnection({ host, port });
    let done = false;

    const finish = (ok: boolean, detail: string) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve({
        ok,
        latencyMs: ok ? Math.max(1, Date.now() - start) : null,
        detail,
      });
    };

    socket.setTimeout(timeoutMs);
    socket.on('connect', () => finish(true, `TCP :${port} ouvert`));
    socket.on('timeout', () => finish(false, `Timeout TCP :${port}`));
    socket.on('error', (err: NodeJS.ErrnoException) =>
      finish(false, `TCP :${port} ${err.code || err.message || 'injoignable'}`)
    );
  });
}

async function probeHttp(
  url: string,
  timeoutMs = 5000
): Promise<{ ok: boolean; latencyMs: number | null; detail: string }> {
  const start = Date.now();
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });
    const latencyMs = Math.max(1, Date.now() - start);
    const ok = res.status < 500;
    return {
      ok,
      latencyMs: ok ? latencyMs : null,
      detail: `HTTP ${res.status}`,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erreur HTTP';
    return {
      ok: false,
      latencyMs: null,
      detail: msg.slice(0, 90),
    };
  }
}

function probeIcmp(
  host: string,
  timeoutMs = 3000
): Promise<{ ok: boolean; latencyMs: number | null; detail: string; unavailable?: boolean }> {
  return new Promise((resolve) => {
    const start = Date.now();
    execFile('ping', ['-c', '1', '-W', '2', host], { timeout: timeoutMs }, (err, stdout, stderr) => {
      if (!err) {
        const match = stdout.match(/time[=<]\s*([\d.]+)\s*ms/i);
        const latencyMs = match ? Math.max(1, Math.round(Number(match[1]))) : Math.max(1, Date.now() - start);
        resolve({ ok: true, latencyMs, detail: `ICMP Echo OK` });
        return;
      }
      const errText = `${stderr || ''} ${err.message || ''}`;
      if (/ENOENT|EPERM|socket|Operation not permitted/i.test(errText)) {
        resolve({
          ok: false,
          latencyMs: null,
          detail: 'ICMP non autorisé sur cet hôte',
          unavailable: true,
        });
        return;
      }
      resolve({ ok: false, latencyMs: null, detail: 'ICMP sans réponse' });
    });
  });
}

async function runProbe(
  rawTarget: string,
  method: ProbeMethod,
  explicitPort?: number | null
): Promise<CheckSample> {
  const parsed = parseTargetInput(rawTarget, explicitPort);
  const ts = Date.now();
  if (!parsed) {
    return {
      ts,
      status: 'inconnu',
      latencyMs: null,
      detail: 'Cible IP/URL invalide ou non autorisée',
      method,
    };
  }

  if (method === 'http' || (method === 'auto' && parsed.isUrl)) {
    const res = await probeHttp(parsed.url);
    return {
      ts,
      status: res.ok ? 'online' : 'offline',
      latencyMs: res.latencyMs,
      detail: res.detail,
      method: 'http',
    };
  }

  if (method === 'tcp' || (method === 'auto' && parsed.port)) {
    const port = parsed.port || 80;
    const res = await probeTcp(parsed.host, port);
    return {
      ts,
      status: res.ok ? 'online' : 'offline',
      latencyMs: res.latencyMs,
      detail: res.detail,
      method: 'tcp',
    };
  }

  if (method === 'icmp') {
    const res = await probeIcmp(parsed.host);
    if (res.unavailable && parsed.port) {
      const tcpRes = await probeTcp(parsed.host, parsed.port);
      return {
        ts,
        status: tcpRes.ok ? 'online' : 'offline',
        latencyMs: tcpRes.latencyMs,
        detail: `${tcpRes.detail} (repli TCP)`,
        method: 'tcp',
      };
    }
    return {
      ts,
      status: res.unavailable ? 'inconnu' : res.ok ? 'online' : 'offline',
      latencyMs: res.latencyMs,
      detail: res.detail,
      method: 'icmp',
    };
  }

  // Auto fallback for bare IP / hostname without port: try ICMP then TCP 443/80
  const icmpRes = await probeIcmp(parsed.host);
  if (icmpRes.ok) {
    return {
      ts,
      status: 'online',
      latencyMs: icmpRes.latencyMs,
      detail: icmpRes.detail,
      method: 'icmp',
    };
  }
  const tcp443 = await probeTcp(parsed.host, 443, 2500);
  if (tcp443.ok) {
    return {
      ts,
      status: 'online',
      latencyMs: tcp443.latencyMs,
      detail: tcp443.detail,
      method: 'tcp',
    };
  }
  const tcp80 = await probeTcp(parsed.host, 80, 2500);
  if (tcp80.ok) {
    return {
      ts,
      status: 'online',
      latencyMs: tcp80.latencyMs,
      detail: tcp80.detail,
      method: 'tcp',
    };
  }

  return {
    ts,
    status: 'offline',
    latencyMs: null,
    detail: icmpRes.unavailable ? 'Ports 443/80 injoignables (précisez un port ou utilisez Heartbeat)' : 'Hôte injoignable (ICMP & 443/80)',
    method: icmpRes.unavailable ? 'tcp' : 'icmp',
  };
}

async function verifySupabaseJwt(token: string): Promise<AuthUser | null> {
  if (!token) return null;
  const cached = tokenCache.get(token);
  if (cached && cached.exp > Date.now()) {
    return cached.user;
  }
  try {
    const res = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
      headers: {
        apikey: SUPABASE_KEY,
        Authorization: `Bearer ${token}`,
      },
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { id?: string; email?: string };
    if (!data?.id) return null;
    const user: AuthUser = { id: data.id, email: data.email || '' };
    tokenCache.set(token, { user, exp: Date.now() + 60_000 });
    return user;
  } catch {
    return null;
  }
}

interface AuthedRequest extends Request {
  authUser?: AuthUser;
}

async function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const auth = req.headers.authorization || '';
  const match = auth.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    res.status(401).json({ error: 'Authentification requise.' });
    return;
  }
  const user = await verifySupabaseJwt(match[1].trim());
  if (!user) {
    res.status(401).json({ error: 'Session expirée ou jeton invalide.' });
    return;
  }
  req.authUser = user;
  next();
}

const wsClients = new Set<WebSocket>();

function broadcastWs(event: string, payload: unknown) {
  const msg = JSON.stringify({ event, payload, ts: Date.now() });
  wsClients.forEach((client) => {
    if (client.readyState === 1) {
      client.send(msg);
    }
  });
}

function recordMonitorSample(entry: MonitorEntry, sample: CheckSample) {
  const prevStatus = entry.lastStatus;
  entry.lastStatus = sample.status;
  entry.lastLatencyMs = sample.latencyMs;
  entry.lastDetail = sample.detail;
  entry.lastCheckedAt = sample.ts;
  entry.consecutiveFailures = sample.status === 'offline' ? entry.consecutiveFailures + 1 : 0;
  entry.history = [...entry.history.slice(-29), sample];
  savePersistedMonitors();

  broadcastWs('monitor:update', entry);
  if (prevStatus !== sample.status && (sample.status === 'offline' || prevStatus === 'offline')) {
    broadcastWs('monitor:alert', {
      equipmentId: entry.equipmentId,
      label: entry.label,
      from: prevStatus,
      to: sample.status,
      detail: sample.detail,
      ts: sample.ts,
    });
  }
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, monitorsCount: monitors.size });
  });

  // Heartbeat push endpoint for remote devices / gateways / scripts behind NAT
  const handleHeartbeat = (req: Request, res: Response) => {
    const equipmentId = String(req.params.equipmentId || '').trim();
    if (!equipmentId) {
      res.status(400).json({ error: 'equipmentId manquant.' });
      return;
    }
    const token = String(
      req.headers['x-monitor-token'] || req.query.token || req.body?.token || ''
    ).trim();

    let entry = monitors.get(equipmentId);
    if (!entry) {
      if (!token) {
        res.status(401).json({ error: 'Jeton de sonde manquant.' });
        return;
      }
      entry = {
        equipmentId,
        orgId: null,
        label: String(req.body?.label || `Équipement #${equipmentId}`),
        target: 'heartbeat',
        method: 'heartbeat',
        port: null,
        intervalSec: 60,
        heartbeatTimeoutSec: 180,
        heartbeatToken: token,
        lastStatus: 'online',
        lastLatencyMs: null,
        lastDetail: 'Heartbeat reçu',
        lastCheckedAt: Date.now(),
        lastHeartbeatAt: Date.now(),
        consecutiveFailures: 0,
        history: [],
      };
      monitors.set(equipmentId, entry);
    } else if (entry.heartbeatToken && entry.heartbeatToken !== token) {
      res.status(403).json({ error: 'Jeton Heartbeat invalide.' });
      return;
    }

    const bodyLatency =
      req.body && typeof req.body.latencyMs === 'number' && Number.isFinite(req.body.latencyMs)
        ? Math.max(1, Math.round(req.body.latencyMs))
        : 1;
    const now = Date.now();
    entry.lastHeartbeatAt = now;
    const detail = String(req.body?.detail || 'Heartbeat reçu (agent en ligne)').slice(0, 120);
    recordMonitorSample(entry, {
      ts: now,
      status: 'online',
      latencyMs: bodyLatency,
      detail,
      method: 'heartbeat',
    });

    res.json({ ok: true, equipmentId, status: 'online', ts: now });
  };

  app.post('/api/heartbeat/:equipmentId', handleHeartbeat);
  app.get('/api/heartbeat/:equipmentId', handleHeartbeat);

  app.get('/api/monitors', requireAuth, (_req: AuthedRequest, res: Response) => {
    const list: Record<string, MonitorEntry> = {};
    monitors.forEach((v, k) => {
      list[k] = v;
    });
    res.json({ monitors: list });
  });

  app.post('/api/monitors/sync', requireAuth, (req: AuthedRequest, res: Response) => {
    const items = Array.isArray(req.body?.items) ? req.body.items : [];
    for (const raw of items) {
      const id = String(raw?.equipmentId || '').trim();
      if (!id) continue;
      const existing = monitors.get(id);
      const token =
        String(raw?.heartbeatToken || existing?.heartbeatToken || '') ||
        crypto.randomBytes(16).toString('hex');
      const method: ProbeMethod = ['auto', 'tcp', 'http', 'icmp', 'heartbeat'].includes(raw?.method)
        ? raw.method
        : 'auto';
      const entry: MonitorEntry = {
        equipmentId: id,
        orgId: raw?.orgId ? String(raw.orgId) : existing?.orgId || null,
        label: String(raw?.label || existing?.label || `Équipement #${id}`),
        target: String(raw?.target || existing?.target || ''),
        method,
        port:
          raw?.port != null && Number.isFinite(Number(raw.port)) ? Number(raw.port) : existing?.port ?? null,
        intervalSec: Math.max(15, Math.min(3600, Number(raw?.intervalSec || existing?.intervalSec || 60))),
        heartbeatTimeoutSec: Math.max(
          30,
          Math.min(86400, Number(raw?.heartbeatTimeoutSec || existing?.heartbeatTimeoutSec || 180))
        ),
        heartbeatToken: token,
        lastStatus: existing?.lastStatus || 'inconnu',
        lastLatencyMs: existing?.lastLatencyMs ?? null,
        lastDetail: existing?.lastDetail || '',
        lastCheckedAt: existing?.lastCheckedAt ?? null,
        lastHeartbeatAt: existing?.lastHeartbeatAt ?? null,
        consecutiveFailures: existing?.consecutiveFailures ?? 0,
        history: existing?.history || [],
      };
      monitors.set(id, entry);
    }
    savePersistedMonitors();
    const list: Record<string, MonitorEntry> = {};
    monitors.forEach((v, k) => {
      list[k] = v;
    });
    res.json({ monitors: list });
  });

  app.post('/api/probe', requireAuth, async (req: AuthedRequest, res: Response) => {
    const equipmentId = String(req.body?.equipmentId || '').trim();
    const target = String(req.body?.target || '').trim();
    const method: ProbeMethod = ['auto', 'tcp', 'http', 'icmp', 'heartbeat'].includes(req.body?.method)
      ? req.body.method
      : 'auto';
    const port =
      req.body?.port != null && req.body.port !== '' && Number.isFinite(Number(req.body.port))
        ? Number(req.body.port)
        : null;

    if (!target && method !== 'heartbeat') {
      res.status(400).json({ error: 'Adresse IP ou URL manquante.' });
      return;
    }

    let entry = equipmentId ? monitors.get(equipmentId) : undefined;
    if (equipmentId && !entry) {
      entry = {
        equipmentId,
        orgId: null,
        label: String(req.body?.label || `Équipement #${equipmentId}`),
        target,
        method,
        port,
        intervalSec: 60,
        heartbeatTimeoutSec: 180,
        heartbeatToken: crypto.randomBytes(16).toString('hex'),
        lastStatus: 'inconnu',
        lastLatencyMs: null,
        lastDetail: '',
        lastCheckedAt: null,
        lastHeartbeatAt: null,
        consecutiveFailures: 0,
        history: [],
      };
      monitors.set(equipmentId, entry);
    }

    if (method === 'heartbeat' && entry) {
      const now = Date.now();
      const timedOut =
        !entry.lastHeartbeatAt || now - entry.lastHeartbeatAt > entry.heartbeatTimeoutSec * 1000;
      const sample: CheckSample = {
        ts: now,
        status: timedOut ? 'offline' : 'online',
        latencyMs: timedOut ? null : entry.lastLatencyMs,
        detail: timedOut
          ? `Aucun heartbeat depuis > ${entry.heartbeatTimeoutSec}s`
          : 'Heartbeat actif',
        method: 'heartbeat',
      };
      recordMonitorSample(entry, sample);
      res.json({ sample, monitor: entry });
      return;
    }

    const sample = await runProbe(target, method, port);
    if (entry) {
      entry.target = target;
      entry.method = method;
      entry.port = port;
      if (req.body?.label) entry.label = String(req.body.label);
      recordMonitorSample(entry, sample);
    }
    res.json({ sample, monitor: entry || null });
  });

  app.post('/api/probe-batch', requireAuth, async (req: AuthedRequest, res: Response) => {
    const items = Array.isArray(req.body?.items) ? req.body.items.slice(0, 60) : [];
    const results = await Promise.all(
      items.map(async (item: { equipmentId?: string; target?: string; method?: ProbeMethod; port?: number | null; label?: string }) => {
        const equipmentId = String(item?.equipmentId || '').trim();
        const target = String(item?.target || '').trim();
        const method: ProbeMethod = ['auto', 'tcp', 'http', 'icmp', 'heartbeat'].includes(String(item?.method))
          ? (item.method as ProbeMethod)
          : 'auto';
        const port =
          item?.port != null && Number.isFinite(Number(item.port)) ? Number(item.port) : null;

        let entry = equipmentId ? monitors.get(equipmentId) : undefined;
        if (equipmentId && !entry) {
          entry = {
            equipmentId,
            orgId: null,
            label: String(item?.label || `Équipement #${equipmentId}`),
            target,
            method,
            port,
            intervalSec: 60,
            heartbeatTimeoutSec: 180,
            heartbeatToken: crypto.randomBytes(16).toString('hex'),
            lastStatus: 'inconnu',
            lastLatencyMs: null,
            lastDetail: '',
            lastCheckedAt: null,
            lastHeartbeatAt: null,
            consecutiveFailures: 0,
            history: [],
          };
          monitors.set(equipmentId, entry);
        }

        if (method === 'heartbeat' && entry) {
          const now = Date.now();
          const timedOut =
            !entry.lastHeartbeatAt || now - entry.lastHeartbeatAt > entry.heartbeatTimeoutSec * 1000;
          const sample: CheckSample = {
            ts: now,
            status: timedOut ? 'offline' : 'online',
            latencyMs: timedOut ? null : entry.lastLatencyMs,
            detail: timedOut ? 'Heartbeat expiré' : 'Heartbeat actif',
            method: 'heartbeat',
          };
          recordMonitorSample(entry, sample);
          return { equipmentId, sample, monitor: entry };
        }

        if (!target) {
          return {
            equipmentId,
            sample: {
              ts: Date.now(),
              status: 'inconnu' as ConnState,
              latencyMs: null,
              detail: 'Aucune IP/URL configurée',
              method,
            },
            monitor: entry || null,
          };
        }

        const sample = await runProbe(target, method, port);
        if (entry) {
          entry.target = target;
          entry.method = method;
          entry.port = port;
          recordMonitorSample(entry, sample);
        }
        return { equipmentId, sample, monitor: entry || null };
      })
    );
    res.json({ results });
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const server = http.createServer(app);
  const wss = new WebSocketServer({ noServer: true });

  server.on('upgrade', async (req, socket, head) => {
    try {
      const u = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      if (u.pathname !== '/ws/monitoring') {
        socket.destroy();
        return;
      }
      const token = u.searchParams.get('token') || '';
      const user = await verifySupabaseJwt(token);
      if (!user) {
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }
      wss.handleUpgrade(req, socket, head, (ws) => {
        wsClients.add(ws);
        const list: Record<string, MonitorEntry> = {};
        monitors.forEach((v, k) => {
          list[k] = v;
        });
        ws.send(JSON.stringify({ event: 'monitor:init', payload: list, ts: Date.now() }));
        ws.on('close', () => {
          wsClients.delete(ws);
        });
      });
    } catch {
      socket.destroy();
    }
  });

  // Periodic background scheduler for due probes & heartbeat expirations
  setInterval(() => {
    const now = Date.now();
    monitors.forEach((entry) => {
      if (entry.method === 'heartbeat') {
        if (
          entry.lastStatus === 'online' &&
          entry.lastHeartbeatAt &&
          now - entry.lastHeartbeatAt > entry.heartbeatTimeoutSec * 1000
        ) {
          recordMonitorSample(entry, {
            ts: now,
            status: 'offline',
            latencyMs: null,
            detail: `Timeout heartbeat (> ${entry.heartbeatTimeoutSec}s)`,
            method: 'heartbeat',
          });
        }
        return;
      }
      if (!entry.target) return;
      const due = !entry.lastCheckedAt || now - entry.lastCheckedAt >= entry.intervalSec * 1000;
      if (due) {
        entry.lastCheckedAt = now;
        void runProbe(entry.target, entry.method, entry.port).then((sample) => {
          recordMonitorSample(entry, sample);
        });
      }
    });
  }, 15_000);

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`Maintenia server listening on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
