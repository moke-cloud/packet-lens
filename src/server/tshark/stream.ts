import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { resolve as resolvePath } from 'node:path';
import type { TcpStreamChunk, TcpStreamData } from '../../shared/types';

const execFileAsync = promisify(execFile);

const MAX_BUFFER = 32 * 1024 * 1024;
const STREAM_TIMEOUT_MS = 30_000;

export interface FollowStreamOptions {
  binaryPath: string;
  filePath: string;
  streamIndex: number;
}

/**
 * `tshark -q -z follow,tcp,ascii,N` の出力を方向別チャンクに分解する。
 *
 * 期待フォーマット:
 *   ===================================================================
 *   Follow: tcp,ascii
 *   Filter: tcp.stream eq N
 *   Node 0: 10.0.0.1:443
 *   Node 1: 10.0.0.2:54321
 *       <-- (s2c chunk text)
 *   <tab>(c2s chunk text)
 *   ===================================================================
 *
 * tshark は c2s をインデント無し / s2c を tab 1 つでインデントして返す。
 */
export async function followTcpStream(
  opts: FollowStreamOptions,
): Promise<TcpStreamData> {
  if (!Number.isInteger(opts.streamIndex) || opts.streamIndex < 0) {
    throw new Error('invalid stream index');
  }

  const pcapPath = resolvePath(opts.filePath);
  const { stdout } = await execFileAsync(
    opts.binaryPath,
    ['-r', pcapPath, '-q', '-z', `follow,tcp,ascii,${opts.streamIndex}`, '-n'],
    {
      timeout: STREAM_TIMEOUT_MS,
      maxBuffer: MAX_BUFFER,
      windowsHide: true,
      env: { ...process.env, WIRESHARK_DISABLE_LUA: '1' },
    },
  );

  return parseFollowOutput(stdout, opts.streamIndex);
}

export function parseFollowOutput(
  text: string,
  streamIndex: number,
): TcpStreamData {
  const lines = text.split(/\r?\n/);
  const chunks: TcpStreamChunk[] = [];

  let inBody = false;
  let currentDir: 'c2s' | 's2c' | null = null;
  let currentBuf: string[] = [];

  const flush = (): void => {
    if (currentDir === null || currentBuf.length === 0) {
      currentBuf = [];
      currentDir = null;
      return;
    }
    chunks.push({
      direction: currentDir,
      text: sanitize(currentBuf.join('\n')),
    });
    currentBuf = [];
    currentDir = null;
  };

  for (const line of lines) {
    // ボディ開始: "Node 1:" の次の行から本体
    if (!inBody) {
      if (/^Node 1:/.test(line)) {
        inBody = true;
      }
      continue;
    }
    // 終端 "===" を含む行が来たら終了
    if (/^=+$/.test(line)) {
      flush();
      break;
    }

    // tshark の follow tcp ascii は server→client (s2c) を tab 1 つでインデント、
    // client→server (c2s) はインデント無し。
    const isS2C = line.startsWith('\t');
    const content = isS2C ? line.slice(1) : line;
    const dir: 'c2s' | 's2c' = isS2C ? 's2c' : 'c2s';

    if (currentDir !== dir) {
      flush();
      currentDir = dir;
    }
    currentBuf.push(content);
  }
  flush();

  return { streamIndex, chunks };
}

function sanitize(text: string): string {
  // 制御文字を '.' に置換 (改行・タブは残す)
  let out = '';
  for (const ch of text) {
    const code = ch.charCodeAt(0);
    if (code === 0x0a || code === 0x09 || code === 0x0d) {
      out += ch;
      continue;
    }
    if (code < 0x20 || code === 0x7f) {
      out += '.';
      continue;
    }
    out += ch;
  }
  // 巨大ストリーム保護 (1 MiB 上限)
  const MAX = 1024 * 1024;
  return out.length > MAX ? out.slice(0, MAX) + '\n... (truncated)' : out;
}
