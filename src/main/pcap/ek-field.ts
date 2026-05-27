// tshark -T ek の出力フィールドはバージョン差で名前が揺れる (ip_ip_src / ip_src 等)。
// 値が string か string[] かも揺れるため defensive アクセスを集約する。

export type EkLayers = Record<string, unknown>;

/** layers[name] を string として取り出す。配列なら先頭要素を返す。 */
export function getStr(layers: EkLayers, ...names: string[]): string | undefined {
  for (const name of names) {
    const v = layers[name];
    if (typeof v === 'string' && v.length > 0) return v;
    if (Array.isArray(v) && v.length > 0 && typeof v[0] === 'string') {
      return v[0];
    }
  }
  return undefined;
}

/** layers[name] を string[] として取り出す。string なら単一要素配列に。 */
export function getStrArr(layers: EkLayers, ...names: string[]): string[] {
  const out: string[] = [];
  for (const name of names) {
    const v = layers[name];
    if (typeof v === 'string' && v.length > 0) {
      out.push(v);
    } else if (Array.isArray(v)) {
      for (const x of v) if (typeof x === 'string' && x.length > 0) out.push(x);
    }
  }
  return out;
}

/** layers[name] を number として取り出す。string でも parse する。 */
export function getNum(layers: EkLayers, ...names: string[]): number | undefined {
  const s = getStr(layers, ...names);
  if (s === undefined) return undefined;
  const n = Number(s);
  return Number.isFinite(n) ? n : undefined;
}

/** tcp.flags は通常 "0x0002" などの hex string */
export function parseHexFlags(s: string | undefined): number {
  if (!s) return 0;
  if (s.startsWith('0x') || s.startsWith('0X')) {
    const n = parseInt(s.slice(2), 16);
    return Number.isFinite(n) ? n : 0;
  }
  const n = parseInt(s, 10);
  return Number.isFinite(n) ? n : 0;
}

export const TcpFlag = {
  FIN: 0x01,
  SYN: 0x02,
  RST: 0x04,
  PSH: 0x08,
  ACK: 0x10,
} as const;
