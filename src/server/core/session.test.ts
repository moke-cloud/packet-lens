import { describe, it, expect, afterEach } from 'vitest';
import { promises as fsp, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';
import { SessionStore } from './session';
import type { ServerConfig } from './config';

function makeConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  return {
    port: 0,
    host: '127.0.0.1',
    dataDir: join(tmpdir(), `pl-test-${randomUUID()}`),
    maxUploadBytes: 1024,
    maxConcurrentTshark: 2,
    sessionTtlMs: 1000,
    sweepIntervalMs: 60_000,
    maxSessions: 100,
    tsharkPath: null,
    ...overrides,
  };
}

const dirsToClean: string[] = [];
afterEach(async () => {
  for (const d of dirsToClean.splice(0)) {
    await fsp.rm(d, { recursive: true, force: true }).catch(() => undefined);
  }
});

async function stage(store: SessionStore, content = 'pcapdata'): Promise<string> {
  const p = join(store.stagingDir(), randomUUID());
  await fsp.writeFile(p, content);
  return p;
}

describe('SessionStore', () => {
  it('adopts an upload into an isolated session dir with fixed filename', async () => {
    const cfg = makeConfig();
    dirsToClean.push(cfg.dataDir);
    const store = new SessionStore(cfg);
    await store.init();

    const staging = await stage(store);
    const session = await store.adopt(staging, 'My Capture.pcap', 8, 'pcap');

    expect(existsSync(session.pcapPath)).toBe(true);
    expect(existsSync(staging)).toBe(false); // moved out of staging
    expect(session.pcapPath.endsWith('capture.pcap')).toBe(true);
    expect(session.fileName).toBe('My Capture.pcap');
    expect(store.get(session.id)).toBe(session);
  });

  it('sanitizes path separators out of the display name', async () => {
    const cfg = makeConfig();
    dirsToClean.push(cfg.dataDir);
    const store = new SessionStore(cfg);
    await store.init();
    const session = await store.adopt(await stage(store), '../../etc/passwd', 8, 'pcapng');
    expect(session.fileName).not.toContain('/');
    expect(session.fileName).not.toContain('\\');
    expect(session.pcapPath.endsWith('capture.pcapng')).toBe(true);
  });

  it('deletes the session directory on delete', async () => {
    const cfg = makeConfig();
    dirsToClean.push(cfg.dataDir);
    const store = new SessionStore(cfg);
    await store.init();
    const session = await store.adopt(await stage(store), 'a.pcap', 8, 'pcap');
    const dir = session.dir;
    await store.delete(session.id);
    expect(existsSync(dir)).toBe(false);
    expect(store.get(session.id)).toBeUndefined();
  });

  it('evicts the oldest session when maxSessions is exceeded', async () => {
    const cfg = makeConfig({ maxSessions: 1 });
    dirsToClean.push(cfg.dataDir);
    const store = new SessionStore(cfg);
    await store.init();
    const first = await store.adopt(await stage(store), 'first.pcap', 8, 'pcap');
    const second = await store.adopt(await stage(store), 'second.pcap', 8, 'pcap');
    expect(store.get(first.id)).toBeUndefined();
    expect(store.get(second.id)).toBe(second);
    expect(store.size).toBe(1);
  });

  it('sweeps idle, finished sessions past TTL but keeps parsing ones', async () => {
    let nowVal = 1_000_000;
    const cfg = makeConfig({ sessionTtlMs: 1000 });
    dirsToClean.push(cfg.dataDir);
    const store = new SessionStore(cfg, () => nowVal);
    await store.init();

    const done = await store.adopt(await stage(store), 'done.pcap', 8, 'pcap');
    const busy = await store.adopt(await stage(store), 'busy.pcap', 8, 'pcap');
    done.status = 'ready'; // 解析完了扱い
    // busy は 'parsing' のまま

    nowVal += 5000; // TTL 超過
    await store.sweep();

    expect(store.get(done.id)).toBeUndefined();
    expect(store.get(busy.id)).toBe(busy); // 解析中は延命
  });
});
