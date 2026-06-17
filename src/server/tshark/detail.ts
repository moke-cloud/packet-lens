import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { resolve as resolvePath } from 'node:path';
import type { HexLine, PacketDetail, ProtocolNode } from '../../shared/types';

const execFileAsync = promisify(execFile);

const MAX_BUFFER = 16 * 1024 * 1024; // 16 MiB / packet (巨大 frame でも余裕を持って)
const DETAIL_TIMEOUT_MS = 15_000;
const CACHE_SIZE = 64;

/** 単純 LRU。filePath+frameNumber → PacketDetail */
class DetailCache {
  private readonly map = new Map<string, PacketDetail>();
  get(key: string): PacketDetail | undefined {
    const v = this.map.get(key);
    if (!v) return undefined;
    // re-insert で recent 化
    this.map.delete(key);
    this.map.set(key, v);
    return v;
  }
  set(key: string, value: PacketDetail): void {
    if (this.map.has(key)) this.map.delete(key);
    this.map.set(key, value);
    while (this.map.size > CACHE_SIZE) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
    }
  }
  clear(): void {
    this.map.clear();
  }
}

const cache = new DetailCache();

export function clearDetailCache(): void {
  cache.clear();
}

export interface FetchDetailOptions {
  binaryPath: string;
  filePath: string;
  frameNumber: number;
}

/** frame.number は整数で、引数として渡る前に呼び出し側で validate しておくこと。 */
export async function fetchPacketDetail(
  opts: FetchDetailOptions,
): Promise<PacketDetail> {
  if (!Number.isInteger(opts.frameNumber) || opts.frameNumber < 1) {
    throw new Error('invalid frame number');
  }
  const key = `${opts.filePath}#${opts.frameNumber}`;
  const cached = cache.get(key);
  if (cached) return cached;

  const pcapPath = resolvePath(opts.filePath);
  const filter = `frame.number==${opts.frameNumber}`;

  // -V (verbose tree) と -x (hex) を並列で取得
  const [vRes, xRes] = await Promise.all([
    execFileAsync(opts.binaryPath, ['-r', pcapPath, '-Y', filter, '-V', '-n', '-l'], {
      timeout: DETAIL_TIMEOUT_MS,
      maxBuffer: MAX_BUFFER,
      windowsHide: true,
      env: { ...process.env, WIRESHARK_DISABLE_LUA: '1' },
    }),
    execFileAsync(opts.binaryPath, ['-r', pcapPath, '-Y', filter, '-x', '-n', '-l'], {
      timeout: DETAIL_TIMEOUT_MS,
      maxBuffer: MAX_BUFFER,
      windowsHide: true,
      env: { ...process.env, WIRESHARK_DISABLE_LUA: '1' },
    }),
  ]);

  const tree = parseVerboseTree(vRes.stdout);
  const hex = parseHexDump(xRes.stdout);

  const detail: PacketDetail = {
    num: opts.frameNumber,
    tree,
    hex,
  };
  cache.set(key, detail);
  return detail;
}

/**
 * tshark -V の階層テキストを 4 スペースインデントに従ってツリー化する。
 *   "Frame 1: ..."        (depth 0)
 *   "    Encapsulation..."(depth 1)
 *   "        Foo: 1"      (depth 2)
 */
function parseVerboseTree(text: string): ProtocolNode[] {
  const lines = text.split(/\r?\n/);
  const root: ProtocolNode[] = [];
  // depth -> 直近に push したノード
  const stack: ProtocolNode[] = [];

  for (const rawLine of lines) {
    if (rawLine.trim().length === 0) continue;
    // インデント空白数
    let i = 0;
    while (i < rawLine.length && rawLine[i] === ' ') i++;
    const depth = Math.floor(i / 4);
    const content = rawLine.slice(i).replace(/\s+$/, '');
    if (content.length === 0) continue;

    const node: ProtocolNode = { name: content, children: [] };

    if (depth === 0) {
      root.push(node);
      stack[0] = node;
      stack.length = 1;
    } else {
      const parent = stack[depth - 1];
      if (!parent) {
        // ツリー逸脱 (途中のレベルが無い) は root に押し込む
        root.push(node);
        stack[0] = node;
        stack.length = 1;
      } else {
        parent.children.push(node);
        stack[depth] = node;
        stack.length = depth + 1;
      }
    }
  }
  return root;
}

/**
 * tshark -x の出力:
 *   "0000  d4 5d 64 c8 23 56 70 71  ad 12 33 21 08 00 45 00   .]d.#Vpq...!..E."
 * 1行 16 バイト固定。最後のパケットは 16 未満になることがある。
 */
function parseHexDump(text: string): HexLine[] {
  const lines = text.split(/\r?\n/);
  const out: HexLine[] = [];
  const re = /^([0-9a-fA-F]{4,8})\s+((?:[0-9a-fA-F]{2}\s?)+)\s{2,}(.*)$/;
  for (const line of lines) {
    const m = re.exec(line);
    if (!m) continue;
    const offset = parseInt(m[1]!, 16);
    if (!Number.isFinite(offset)) continue;
    const hexStr = m[2]!.trim();
    const asciiRaw = m[3] ?? '';
    const bytes = hexStr.split(/\s+/).filter((s) => s.length === 2);
    const hexCells: string[] = [];
    for (let i = 0; i < 16; i++) {
      hexCells.push(bytes[i] ?? '');
    }
    // ASCII を 16 文字に揃える (短ければ pad)
    const ascii = asciiRaw.slice(0, 16).padEnd(16, ' ');
    out.push({ offset, hex: hexCells, ascii });
  }
  return out;
}
