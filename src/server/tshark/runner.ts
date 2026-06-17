import { spawn, type ChildProcess } from 'node:child_process';
import { createInterface } from 'node:readline';
import { resolve as resolvePath } from 'node:path';
import { killProcessTree } from './kill';

export interface TsharkRunOptions {
  binaryPath: string;
  pcapPath: string;
  /** 壁時計タイムアウト (ms)。超過したら kill して reject する。 */
  timeoutMs: number;
  /** これを超えたら処理を打ち切る（truncated=true で resolve）。DoS / メモリ保護。 */
  maxPackets: number;
}

export interface TsharkEvent {
  type: 'packet';
  layers: Record<string, unknown>;
}

export interface TsharkRunResult {
  packetCount: number;
  durationSec: number;
  truncated: boolean;
}

export interface TsharkRunHandle {
  child: ChildProcess;
  /** 解析を即時中断する（SSE 切断時など）。done は 'aborted' で reject される。 */
  abort: () => void;
  done: Promise<TsharkRunResult>;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/**
 * -T ek の本体行から layers を取り出す。tshark バージョン差を吸収:
 *  - 新しめ (4.x): {"timestamp": "...", "layers": {...}}   ← layers が直下
 *  - 古い形式:      {"timestamp": "...", "_source": {"layers": {...}}}
 */
function getLayers(value: unknown): Record<string, unknown> | null {
  if (!isObject(value)) return null;
  if (isObject(value.layers)) return value.layers;
  const source = value._source;
  if (isObject(source) && isObject(source.layers)) return source.layers;
  return null;
}

const CONTROL_CHAR_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;

function sanitizeForMessage(text: string): string {
  return text.replace(CONTROL_CHAR_RE, '?');
}

/**
 * tshark を子プロセスで起動し、Elasticsearch JSON (ndjson) ストリームを行単位でパースする。
 * セキュリティ / 堅牢性:
 *  - シェル非経由 (spawn + args 配列)。pcapPath はサーバー生成の固定名なので option 注入不可。
 *  - 名前解決を無効化する -n を常用（外部 DNS への流出・遅延を防ぐ）。
 *  - WIRESHARK_DISABLE_LUA=1 で Lua dissector を無効化し攻撃面を縮小。
 *  - 壁時計タイムアウトと最大パケット数で暴走 pcap / 巨大ファイルを防護。
 */
export function runTshark(
  opts: TsharkRunOptions,
  onPacket: (ev: TsharkEvent) => void,
): TsharkRunHandle {
  const pcapPath = resolvePath(opts.pcapPath);
  const args = ['-r', pcapPath, '-T', 'ek', '-n'];

  const startedAt = Date.now();
  const child = spawn(opts.binaryPath, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
    env: { ...process.env, WIRESHARK_DISABLE_LUA: '1' },
  });

  let packetCount = 0;
  let truncated = false;
  let aborted = false;
  let timedOut = false;
  let settled = false;
  let stderrBuf = '';
  let timer: ReturnType<typeof setTimeout> | null = null;

  const abort = (): void => {
    aborted = true;
    killProcessTree(child);
  };

  const done = new Promise<TsharkRunResult>((resolve, reject) => {
    if (!child.stdout) {
      reject(new Error('tshark stdout was not piped'));
      return;
    }

    const finish = (fn: () => void): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      fn();
    };

    timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(child);
    }, opts.timeoutMs);
    timer.unref?.();

    const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });

    rl.on('line', (line) => {
      if (truncated || aborted || timedOut) return;
      const trimmed = line.trim();
      if (trimmed.length === 0) return;

      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        return;
      }

      // -T ek は 2 行 1 組: index ヘッダー行 + 本体行。index 行はスキップ
      if (isObject(parsed) && 'index' in parsed) return;

      const layers = getLayers(parsed);
      if (layers) {
        packetCount++;
        onPacket({ type: 'packet', layers });
        if (packetCount >= opts.maxPackets) {
          truncated = true;
          killProcessTree(child);
        }
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderrBuf.length < 8192) stderrBuf += chunk.toString('utf8');
    });

    child.on('error', (err) => {
      rl.close();
      finish(() => reject(err));
    });

    child.on('close', (code) => {
      rl.close();
      const durationSec = (Date.now() - startedAt) / 1000;
      if (aborted) {
        finish(() => reject(new Error('aborted')));
        return;
      }
      if (timedOut) {
        finish(() =>
          reject(
            new Error(`解析がタイムアウトしました (${(opts.timeoutMs / 1000).toFixed(0)}s 超過)`),
          ),
        );
        return;
      }
      if (truncated || code === 0) {
        finish(() => resolve({ packetCount, durationSec, truncated }));
        return;
      }
      // クライアントに渡りうるので、サーバー実パス（セッション一時ファイル）を伏せる。
      const tail = sanitizeForMessage(stderrBuf.slice(-500)).split(pcapPath).join('capture');
      finish(() => reject(new Error(`tshark exited with code ${code}: ${tail}`)));
    });
  });

  return { child, abort, done };
}
