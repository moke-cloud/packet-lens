import { useMemo, useState } from 'react';
import type { HexLine } from '@shared/types';

interface Props {
  hex: HexLine[];
}

export function HexView({ hex }: Props): JSX.Element {
  const [query, setQuery] = useState('');

  const { matchedLines, matchedAsciiSet } = useMemo(
    () => computeMatches(hex, query),
    [hex, query],
  );

  if (hex.length === 0) {
    return <div className="hexview__empty">バイナリデータはありません</div>;
  }

  return (
    <div className="hexview">
      <div className="hexview__toolbar">
        <input
          type="text"
          className="input"
          placeholder="ASCII または HEX (例: GET, 47 45 54) で検索"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        {query.length > 0 && (
          <span className="view__chip">{matchedLines.size} 行マッチ</span>
        )}
      </div>
      <div className="hexview__body">
        {hex.map((line, i) => {
          const matched = matchedLines.has(i);
          return (
            <div
              key={i}
              className={`hexview__line${matched ? ' hexview__line--match' : ''}`}
            >
              <span className="hexview__offset">
                {line.offset.toString(16).padStart(8, '0')}
              </span>
              <span className="hexview__hex">
                {line.hex.map((b, j) => (
                  <span
                    key={j}
                    className={
                      matched && matchedAsciiSet.has(`${i}:${j}`) ? 'hexview__byte--hi' : ''
                    }
                  >
                    {b || '  '}
                    {j === 7 ? ' ' : ''}
                  </span>
                ))}
              </span>
              <span className="hexview__ascii">
                {line.ascii.split('').map((ch, j) => {
                  const printable = ch.charCodeAt(0) >= 0x20 && ch.charCodeAt(0) < 0x7f;
                  const display = printable ? ch : '.';
                  return (
                    <span
                      key={j}
                      className={
                        matched && matchedAsciiSet.has(`${i}:${j}`) ? 'hexview__byte--hi' : ''
                      }
                    >
                      {display}
                    </span>
                  );
                })}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

interface MatchResult {
  matchedLines: Set<number>;
  /** 「line番号:列番号」のセット (列番号は 0-15) */
  matchedAsciiSet: Set<string>;
}

/**
 * 検索クエリを 2 通りで解釈:
 *   1) ASCII 文字列 → そのまま byte 列に変換してバイト連続マッチ
 *   2) 16進 (ホワイトスペース区切り or 連続) → byte 列にしてマッチ
 */
function computeMatches(hex: HexLine[], rawQuery: string): MatchResult {
  const empty: MatchResult = { matchedLines: new Set(), matchedAsciiSet: new Set() };
  const q = rawQuery.trim();
  if (q.length === 0) return empty;

  const allBytes: number[] = [];
  const positions: Array<{ line: number; col: number }> = [];
  for (let i = 0; i < hex.length; i++) {
    const line = hex[i]!;
    for (let j = 0; j < line.hex.length; j++) {
      const cell = line.hex[j];
      if (!cell || cell.trim().length === 0) continue;
      const n = parseInt(cell, 16);
      if (!Number.isFinite(n)) continue;
      allBytes.push(n);
      positions.push({ line: i, col: j });
    }
  }
  if (allBytes.length === 0) return empty;

  const queryBytes = parseQueryBytes(q);
  if (queryBytes.length === 0) return empty;

  const matchedLines = new Set<number>();
  const matchedAsciiSet = new Set<string>();
  for (let i = 0; i + queryBytes.length <= allBytes.length; i++) {
    let ok = true;
    for (let k = 0; k < queryBytes.length; k++) {
      if (allBytes[i + k] !== queryBytes[k]) {
        ok = false;
        break;
      }
    }
    if (ok) {
      for (let k = 0; k < queryBytes.length; k++) {
        const pos = positions[i + k]!;
        matchedLines.add(pos.line);
        matchedAsciiSet.add(`${pos.line}:${pos.col}`);
      }
    }
  }
  return { matchedLines, matchedAsciiSet };
}

function parseQueryBytes(q: string): number[] {
  const compact = q.replace(/\s+/g, '');
  // 全部 hex char + 偶数長なら hex として扱う
  if (/^[0-9a-fA-F]+$/.test(compact) && compact.length >= 2 && compact.length % 2 === 0) {
    const out: number[] = [];
    for (let i = 0; i < compact.length; i += 2) {
      out.push(parseInt(compact.slice(i, i + 2), 16));
    }
    return out;
  }
  // それ以外は ASCII バイト列として扱う
  const out: number[] = [];
  for (const ch of q) {
    out.push(ch.charCodeAt(0) & 0xff);
  }
  return out;
}
