// tshark -T ek の出力アクセスを集約する。バージョン差を吸収する:
//  - フィールド名の揺れ (ip_ip_src / ip_src 等)
//  - 値型の揺れ (string / string[] / number / boolean / null)
//  - layers のネスト (4.x は {ip:{ip_ip_src:..}}、古い版はフラット {ip_ip_src:..})
//  - 時刻表現 (epoch 秒の数値文字列 / ISO-8601 文字列)

export type EkLayers = Record<string, unknown>;

/**
 * tshark -T ek の layers を 1 段フラット化する。
 * 4.x: { frame:{...}, ip:{...}, tcp:{...} } → 各プロトコルオブジェクトの中身を 1 つの map に統合。
 * 古い版: 既にフラット ({ ip_ip_src: "..." }) ならそのまま。
 */
export function flattenEkLayers(raw: Record<string, unknown>): EkLayers {
  const flat: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
      // プロトコル層オブジェクト → 中身を展開。
      // トンネル (IP-in-IP / GRE) や ICMP 内包 IP では同名プロトコルが二度現れる。
      // その場合は「最初に出た方（=外側レイヤ）」を優先し、後勝ちで上書きしない。
      for (const [innerKey, innerVal] of Object.entries(value as Record<string, unknown>)) {
        if (!(innerKey in flat)) flat[innerKey] = innerVal;
      }
    } else if (!(key in flat)) {
      flat[key] = value;
    }
  }
  return flat;
}

function coerce(v: unknown): string | undefined {
  if (typeof v === 'string') return v.length > 0 ? v : undefined;
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  if (typeof v === 'boolean') return v ? '1' : '0';
  return undefined;
}

/** layers[name] を string として取り出す。number/boolean は文字列に正規化、配列は先頭要素。 */
export function getStr(layers: EkLayers, ...names: string[]): string | undefined {
  for (const name of names) {
    const v = layers[name];
    const s = coerce(v);
    if (s !== undefined) return s;
    if (Array.isArray(v) && v.length > 0) {
      const first = coerce(v[0]);
      if (first !== undefined) return first;
    }
  }
  return undefined;
}

/** layers[name] を string[] として取り出す。string/number なら単一要素配列に。 */
export function getStrArr(layers: EkLayers, ...names: string[]): string[] {
  const out: string[] = [];
  for (const name of names) {
    const v = layers[name];
    if (Array.isArray(v)) {
      for (const x of v) {
        const s = coerce(x);
        if (s !== undefined) out.push(s);
      }
    } else {
      const s = coerce(v);
      if (s !== undefined) out.push(s);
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

/**
 * フィールドの存在判定。tshark の FT_NONE フィールド (tcp.analysis.retransmission 等) は
 * 値が null / "" でも「存在＝条件成立」を意味するため、値ではなくキーの有無で判定する。
 */
export function hasField(layers: EkLayers, ...names: string[]): boolean {
  for (const name of names) {
    if (Object.prototype.hasOwnProperty.call(layers, name)) return true;
  }
  return false;
}

/**
 * frame.time_epoch を epoch ミリ秒に変換する。
 * 数値文字列 (epoch 秒) と ISO-8601 文字列の両方に対応。
 */
export function parseEpochMs(s: string | undefined): number {
  if (s === undefined) return Date.now();
  const n = Number(s);
  if (Number.isFinite(n)) return n * 1000;
  // ISO-8601 (tshark 4.x の ek は ".000000000Z" のようにナノ秒精度を付ける)
  let iso = s;
  // 小数部を 3 桁 (ms) に丸めて Date.parse の互換性を確保
  iso = iso.replace(/(\.\d{3})\d+/, '$1');
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : Date.now();
}

/** tcp.flags は "0x0002" (hex) か "2" (decimal) のどちらでも来る。 */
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
