import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { existsSync, promises as fsp } from 'node:fs';
import { platform } from 'node:os';
import { basename, join } from 'node:path';
import { app } from 'electron';
import type { TsharkStatus } from '@shared/types';

const execFileAsync = promisify(execFile);

const SETTINGS_FILE = 'tshark-path.txt';
const ALLOWED_TSHARK_NAMES = new Set(['tshark', 'tshark.exe']);

function settingsPath(): string {
  return join(app.getPath('userData'), SETTINGS_FILE);
}

async function readUserOverride(): Promise<string | null> {
  try {
    const raw = await fsp.readFile(settingsPath(), 'utf8');
    const trimmed = raw.trim();
    if (trimmed.length === 0) return null;
    // 起動時に override の妥当性を最低限ガード: basename が tshark/tshark.exe であること
    const name = basename(trimmed).toLowerCase();
    if (!ALLOWED_TSHARK_NAMES.has(name)) return null;
    return trimmed;
  } catch {
    return null;
  }
}

export async function writeUserOverride(path: string): Promise<void> {
  await fsp.mkdir(app.getPath('userData'), { recursive: true });
  await fsp.writeFile(settingsPath(), path, 'utf8');
}

function standardPaths(): string[] {
  const os = platform();
  if (os === 'win32') {
    return [
      'C:\\Program Files\\Wireshark\\tshark.exe',
      'C:\\Program Files (x86)\\Wireshark\\tshark.exe',
    ];
  }
  if (os === 'darwin') {
    return [
      '/Applications/Wireshark.app/Contents/MacOS/tshark',
      '/usr/local/bin/tshark',
      '/opt/homebrew/bin/tshark',
    ];
  }
  return ['/usr/bin/tshark', '/usr/local/bin/tshark'];
}

interface ProbeResult {
  ok: boolean;
  version: string | null;
}

async function probe(binPath: string): Promise<ProbeResult> {
  try {
    const { stdout } = await execFileAsync(binPath, ['-v'], { timeout: 5000 });
    const firstLine = stdout.split(/\r?\n/)[0]?.trim() ?? null;
    return { ok: true, version: firstLine };
  } catch {
    return { ok: false, version: null };
  }
}

async function probeFromEnvPath(): Promise<ProbeResult & { resolved: string | null }> {
  const cmd = platform() === 'win32' ? 'tshark.exe' : 'tshark';
  const result = await probe(cmd);
  return { ...result, resolved: result.ok ? cmd : null };
}

export async function locateTshark(): Promise<TsharkStatus> {
  const searched: string[] = [];

  // 1) 標準パス（PATH の前に試す: PATH上の悪意ある同名バイナリにフォールバックされないため）
  for (const p of standardPaths()) {
    searched.push(p);
    if (existsSync(p)) {
      const r = await probe(p);
      if (r.ok) {
        return { found: true, path: p, version: r.version, searchedPaths: searched };
      }
    }
  }

  // 2) ユーザー手動指定
  const override = await readUserOverride();
  if (override) {
    searched.push(`user-override: ${override}`);
    if (existsSync(override)) {
      const r = await probe(override);
      if (r.ok) {
        return {
          found: true,
          path: override,
          version: r.version,
          searchedPaths: searched,
        };
      }
    }
  }

  // 3) PATH のフォールバック
  const env = await probeFromEnvPath();
  searched.push(env.ok ? 'PATH' : 'PATH (not found)');
  if (env.ok && env.resolved) {
    return {
      found: true,
      path: env.resolved,
      version: env.version,
      searchedPaths: searched,
    };
  }

  return { found: false, path: null, version: null, searchedPaths: searched };
}
