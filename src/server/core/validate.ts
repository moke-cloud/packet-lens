// 入力検証。アップロードされた pcap の真正性チェックと、tshark に渡す前のサニタイズを集約する。
// すべての tshark 呼び出しは execFile/spawn の args 配列経由（シェル非経由）なのでシェル注入は無いが、
// display filter (-Y) は tshark の式として解釈されるため文字種を allowlist で制限する。

export type PcapKind = 'pcap' | 'pcapng';

/**
 * 先頭バイトのマジックナンバーで pcap / pcapng を判定する。
 * - classic libpcap (µs):  D4 C3 B2 A1 (LE) / A1 B2 C3 D4 (BE)
 * - libpcap nanosecond:    4D 3C B2 A1 (LE) / A1 B2 3C 4D (BE)
 * - pcapng:                先頭 Block Type = 0A 0D 0D 0A、offset 8 に Byte-Order Magic
 *                          1A 2B 3C 4D (BE) / 4D 3C 2B 1A (LE)
 * 判定できなければ null。
 */
export function sniffPcapKind(buf: Buffer): PcapKind | null {
  if (buf.length < 4) return null;
  const m32 = buf.readUInt32BE(0);

  // pcapng: SHB block type
  if (m32 === 0x0a0d0d0a) {
    if (buf.length < 12) return null;
    const bom = buf.readUInt32BE(8);
    if (bom === 0x1a2b3c4d || bom === 0x4d3c2b1a) return 'pcapng';
    return null;
  }

  // classic / nanosecond libpcap (両エンディアン)
  switch (m32) {
    case 0xa1b2c3d4: // BE µs
    case 0xd4c3b2a1: // LE µs
    case 0xa1b23c4d: // BE ns
    case 0x4d3cb2a1: // LE ns
      return 'pcap';
    default:
      return null;
  }
}

const MAX_FILTER_LEN = 4096;
/** Wireshark display filter の正常表現に十分な allowlist。注入になりうる文字 (;, $, `, バックスラッシュ等) を排除。 */
const FILTER_ALLOWED = /^[\w\s=!<>().|&"'\-+*/:.,?[\]@]*$/;

export interface FilterCheck {
  ok: boolean;
  reason?: string;
}

/** display filter を tshark -Y に渡す前の検証。空文字は「フィルタ無し」として許可。 */
export function checkDisplayFilter(filter: unknown): FilterCheck {
  if (typeof filter !== 'string') return { ok: false, reason: 'filter must be a string' };
  if (filter.length > MAX_FILTER_LEN) return { ok: false, reason: 'filter too long' };
  // 先頭ハイフンは tshark のオプションと誤認されうる（spawn でも option injection は防げない）
  if (filter.trimStart().startsWith('-')) {
    return { ok: false, reason: 'filter must not start with "-"' };
  }
  if (filter.length > 0 && !FILTER_ALLOWED.test(filter)) {
    return { ok: false, reason: 'filter contains disallowed characters' };
  }
  return { ok: true };
}

/** frame.number に使う整数の検証 (1〜10,000,000)。 */
export function parseFrameNumber(raw: unknown): number | null {
  const n = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isInteger(n)) return null;
  if (n < 1 || n > 10_000_000) return null;
  return n;
}

/** tcp.stream index の検証 (0〜1,000,000)。 */
export function parseStreamIndex(raw: unknown): number | null {
  const n = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isInteger(n)) return null;
  if (n < 0 || n > 1_000_000) return null;
  return n;
}

/** セッション ID として受け取った文字列の形式検証 (UUID v4 のみ許可、パストラバーサル防止)。 */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export function isValidSessionId(raw: unknown): raw is string {
  return typeof raw === 'string' && UUID_RE.test(raw);
}
