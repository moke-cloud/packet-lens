import { spawn, type ChildProcess } from 'node:child_process';
import { createInterface } from 'node:readline';
import { resolve as resolvePath } from 'node:path';

export interface TsharkRunOptions {
  binaryPath: string;
  pcapPath: string;
}

export interface TsharkEvent {
  type: 'packet';
  packet: TsharkEkPacket;
}

export interface TsharkEkPacket {
  timestamp: string;
  _source: {
    layers: Record<string, unknown>;
  };
}

export interface TsharkRunHandle {
  child: ChildProcess;
  done: Promise<{ packetCount: number; durationSec: number }>;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function isEkPacket(value: unknown): value is TsharkEkPacket {
  if (!isObject(value)) return false;
  const source = value._source;
  if (!isObject(source)) return false;
  return isObject(source.layers);
}

const CONTROL_CHAR_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;

function sanitizeForMessage(text: string): string {
  return text.replace(CONTROL_CHAR_RE, '?');
}

/**
 * tshark を子プロセスで起動し、Elasticsearch JSON (ndjson) ストリームを行単位でパースする。
 * pcapPath は絶対パスに正規化してから渡す（オプションっぽい先頭ハイフン対策の防御深層化）。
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
  });

  let packetCount = 0;
  let stderrBuf = '';

  const done = new Promise<{ packetCount: number; durationSec: number }>(
    (resolve, reject) => {
      if (!child.stdout) {
        reject(new Error('tshark stdout was not piped'));
        return;
      }

      const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });

      rl.on('line', (line) => {
        const trimmed = line.trim();
        if (trimmed.length === 0) return;

        let parsed: unknown;
        try {
          parsed = JSON.parse(trimmed);
        } catch {
          return;
        }

        // -T ek は 2 行 1 組: index ヘッダー行 + source 本体行。index 行はスキップ
        if (isObject(parsed) && 'index' in parsed) return;

        if (isEkPacket(parsed)) {
          packetCount++;
          onPacket({ type: 'packet', packet: parsed });
        }
      });

      child.stderr?.on('data', (chunk: Buffer) => {
        stderrBuf += chunk.toString('utf8');
      });

      child.on('error', (err) => {
        rl.close();
        reject(err);
      });

      child.on('close', (code) => {
        rl.close();
        const durationSec = (Date.now() - startedAt) / 1000;
        if (code === 0) {
          resolve({ packetCount, durationSec });
          return;
        }
        const tail = sanitizeForMessage(stderrBuf.slice(-500));
        reject(new Error(`tshark exited with code ${code}: ${tail}`));
      });
    },
  );

  return { child, done };
}
