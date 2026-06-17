import { useMemo, useState } from 'react';
import type { AnalysisSummary, Connection } from '@shared/types';
import { usePcapStore } from '../stores/pcap';
import { StatusBadge } from '../components/StatusBadge';
import { formatBytes, formatDuration, hostnameOrIp } from '../lib/format';

type SortKey = 'packets' | 'bytes' | 'lastTs' | 'duration' | 'status';

interface Props {
  summary: AnalysisSummary;
}

export function EndpointsView({ summary }: Props): JSX.Element {
  const selectedConnId = usePcapStore((s) => s.selectedConnId);
  const selectConnection = usePcapStore((s) => s.selectConnection);
  const setView = usePcapStore((s) => s.setView);
  const selectIp = usePcapStore((s) => s.selectIp);

  const [sortKey, setSortKey] = useState<SortKey>('bytes');
  const [asc, setAsc] = useState(false);
  const [query, setQuery] = useState('');

  const ipToHost = useMemo(() => {
    const m = new Map<string, string>();
    for (const a of summary.dns) m.set(a.ip, a.hostname);
    return m;
  }, [summary.dns]);

  const rows = useMemo(() => {
    const items = summary.connections.slice();
    if (query.trim().length > 0) {
      const q = query.toLowerCase();
      const filtered = items.filter((c) => {
        const hs = (ipToHost.get(c.src) ?? '').toLowerCase();
        const hd = (ipToHost.get(c.dst) ?? '').toLowerCase();
        return (
          c.src.toLowerCase().includes(q) ||
          c.dst.toLowerCase().includes(q) ||
          hs.includes(q) ||
          hd.includes(q) ||
          c.proto.includes(q) ||
          String(c.sport).includes(q) ||
          String(c.dport).includes(q)
        );
      });
      items.length = 0;
      items.push(...filtered);
    }
    items.sort((a, b) => compare(a, b, sortKey));
    if (!asc) items.reverse();
    return items;
  }, [summary.connections, query, sortKey, asc, ipToHost]);

  function toggleSort(key: SortKey): void {
    if (sortKey === key) setAsc((v) => !v);
    else {
      setSortKey(key);
      setAsc(false);
    }
  }

  function onRowClick(c: Connection): void {
    selectConnection(c.id);
  }

  function onRowDoubleClick(c: Connection): void {
    selectConnection(c.id);
    setView('packets');
  }

  function onIpClick(e: React.MouseEvent, ip: string): void {
    e.stopPropagation();
    selectIp(ip);
  }

  return (
    <div className="view">
      <div className="view__toolbar">
        <input
          type="text"
          className="input"
          placeholder="IP / ホスト名 / ポートで絞り込み"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <div className="view__count">
          {rows.length.toLocaleString()} / {summary.connections.length.toLocaleString()} 接続
        </div>
      </div>
      <div className="endpoints">
        <table className="endpoints__table">
          <thead>
            <tr>
              <th>送信元</th>
              <th>宛先</th>
              <th>Proto</th>
              <th className="sortable" onClick={() => toggleSort('packets')}>
                Packets{sortIndicator(sortKey, asc, 'packets')}
              </th>
              <th className="sortable" onClick={() => toggleSort('bytes')}>
                Bytes{sortIndicator(sortKey, asc, 'bytes')}
              </th>
              <th>↑ ↓</th>
              <th>Retx/RST</th>
              <th className="sortable" onClick={() => toggleSort('duration')}>
                Duration{sortIndicator(sortKey, asc, 'duration')}
              </th>
              <th className="sortable" onClick={() => toggleSort('status')}>
                状態{sortIndicator(sortKey, asc, 'status')}
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((c) => {
              const srcLabel = hostnameOrIp(c.src, ipToHost);
              const dstLabel = hostnameOrIp(c.dst, ipToHost);
              const total = c.bytesC2S + c.bytesS2C;
              return (
                <tr
                  key={c.id}
                  className={`endpoints__row${selectedConnId === c.id ? ' endpoints__row--selected' : ''}`}
                  onClick={() => onRowClick(c)}
                  onDoubleClick={() => onRowDoubleClick(c)}
                  title="クリックで絞り込み / ダブルクリックでパケット一覧"
                >
                  <td className="endpoints__addr">
                    <button
                      type="button"
                      className="linklike"
                      onClick={(e) => onIpClick(e, c.src)}
                    >
                      {srcLabel}
                    </button>
                    <span className="endpoints__port">:{c.sport}</span>
                  </td>
                  <td className="endpoints__addr">
                    <button
                      type="button"
                      className="linklike"
                      onClick={(e) => onIpClick(e, c.dst)}
                    >
                      {dstLabel}
                    </button>
                    <span className="endpoints__port">:{c.dport}</span>
                  </td>
                  <td className="endpoints__proto">{c.proto.toUpperCase()}</td>
                  <td className="endpoints__num">{c.packets.toLocaleString()}</td>
                  <td className="endpoints__num">{formatBytes(total)}</td>
                  <td className="endpoints__bidir">
                    {formatBytes(c.bytesC2S)} / {formatBytes(c.bytesS2C)}
                  </td>
                  <td className="endpoints__num">
                    {c.retransmissions > 0 || c.resets > 0
                      ? `${c.retransmissions}/${c.resets}`
                      : '-'}
                  </td>
                  <td className="endpoints__num">
                    {formatDuration(c.lastTs - c.firstTs)}
                  </td>
                  <td>
                    <StatusBadge status={c.status} />
                  </td>
                </tr>
              );
            })}
            {rows.length === 0 && (
              <tr>
                <td colSpan={9} className="endpoints__empty">
                  接続が見つかりませんでした
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function sortIndicator(cur: SortKey, asc: boolean, target: SortKey): string {
  if (cur !== target) return '';
  return asc ? ' ↑' : ' ↓';
}

const STATUS_ORDER: Record<Connection['status'], number> = {
  reset: 0,
  syn_only: 1,
  retx: 2,
  unidir: 3,
  ok: 4,
};

function compare(a: Connection, b: Connection, key: SortKey): number {
  switch (key) {
    case 'packets':
      return a.packets - b.packets;
    case 'bytes':
      return a.bytesC2S + a.bytesS2C - (b.bytesC2S + b.bytesS2C);
    case 'lastTs':
      return a.lastTs - b.lastTs;
    case 'duration':
      return a.lastTs - a.firstTs - (b.lastTs - b.firstTs);
    case 'status':
      return STATUS_ORDER[a.status] - STATUS_ORDER[b.status];
  }
}
