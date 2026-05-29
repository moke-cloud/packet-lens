// tshark バイナリ検出。Electron 非依存。サーバー管理者が PACKETLENS_TSHARK_PATH で明示指定するか、
// 標準パス → PATH の順で自動検出する。UI からの設定は不可（任意実行ファイル指定による RCE 防止）。
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { existsSync } from 'node:fs';
import { platform } from 'node:os';
import { basename } from 'node:path';
import type { TsharkStatus } from '../../shared/types';

const execFileAsync = promisify(execFile);

const ALLOWED_TSHARK_NAMES = new Set(['tshark', 'tshark.exe']);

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
  return ['/usr/bin/tshark', '/usr/local/bin/tshark', '/usr/sbin/tshark'];
}

interface ProbeResult {
  ok: boolean;
  version: string | null;
}

async function probe(binPath: string): Promise<ProbeResult> {
  try {
    const { stdout } = await execFileAsync(binPath, ['-v'], {
      timeout: 5000,
      windowsHide: true,
    });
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

/**
 * tshark を検出する。
 * 1) 管理者指定 (PACKETLENS_TSHARK_PATH) — basename allowlist で最低限ガード
 * 2) 標準インストールパス (PATH より先に試し、PATH poisoning を回避)
 * 3) PATH フォールバック
 */
export async function locateTshark(explicitPath: string | null): Promise<TsharkStatus> {
  const searched: string[] = [];

  if (explicitPath) {
    const name = basename(explicitPath).toLowerCase();
    if (!ALLOWED_TSHARK_NAMES.has(name)) {
      searched.push('PACKETLENS_TSHARK_PATH rejected: filename must be tshark/tshark.exe');
    } else {
      searched.push(`PACKETLENS_TSHARK_PATH: ${explicitPath}`);
      if (existsSync(explicitPath)) {
        const r = await probe(explicitPath);
        if (r.ok) {
          return { found: true, path: explicitPath, version: r.version, searchedPaths: searched };
        }
      }
    }
  }

  for (const p of standardPaths()) {
    searched.push(p);
    if (existsSync(p)) {
      const r = await probe(p);
      if (r.ok) {
        return { found: true, path: p, version: r.version, searchedPaths: searched };
      }
    }
  }

  const env = await probeFromEnvPath();
  searched.push(env.ok ? 'PATH' : 'PATH (not found)');
  if (env.ok && env.resolved) {
    return { found: true, path: env.resolved, version: env.version, searchedPaths: searched };
  }

  return { found: false, path: null, version: null, searchedPaths: searched };
}
