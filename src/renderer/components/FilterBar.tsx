import type { AnalysisSummary } from '@shared/types';
import { usePcapStore } from '../stores/pcap';
import { formatRelativeMs, hostnameOrIp } from '../lib/format';
import { useMemo } from 'react';

interface Props {
  summary: AnalysisSummary;
}

export function FilterBar({ summary }: Props): JSX.Element | null {
  const selectedConnId = usePcapStore((s) => s.selectedConnId);
  const selectedIp = usePcapStore((s) => s.selectedIp);
  const selectedProtocol = usePcapStore((s) => s.selectedProtocol);
  const timeRange = usePcapStore((s) => s.timeRange);
  const selectConnection = usePcapStore((s) => s.selectConnection);
  const selectIp = usePcapStore((s) => s.selectIp);
  const selectProtocol = usePcapStore((s) => s.selectProtocol);
  const setTimeRange = usePcapStore((s) => s.setTimeRange);
  const resetFilter = usePcapStore((s) => s.resetFilter);

  const ipToHost = useMemo(() => {
    const m = new Map<string, string>();
    for (const a of summary.dns) m.set(a.ip, a.hostname);
    return m;
  }, [summary.dns]);

  const conn = selectedConnId !== null ? summary.connections[selectedConnId] ?? null : null;
  const baseTs = summary.startTs || 0;

  const hasAny =
    conn !== null || selectedIp !== null || selectedProtocol !== null || timeRange !== null;
  if (!hasAny) return null;

  return (
    <div className="filterbar">
      <span className="filterbar__label">絞り込み:</span>
      {conn && (
        <Chip
          label={`${hostnameOrIp(conn.src, ipToHost)}:${conn.sport} ↔ ${hostnameOrIp(conn.dst, ipToHost)}:${conn.dport} (${conn.proto.toUpperCase()})`}
          onClear={() => selectConnection(null)}
        />
      )}
      {selectedIp && (
        <Chip
          label={`IP: ${hostnameOrIp(selectedIp, ipToHost)}`}
          onClear={() => selectIp(null)}
        />
      )}
      {selectedProtocol && (
        <Chip label={`Proto: ${selectedProtocol}`} onClear={() => selectProtocol(null)} />
      )}
      {timeRange && (
        <Chip
          label={`Time: ${formatRelativeMs(timeRange.startMs, baseTs)} 〜 ${formatRelativeMs(timeRange.endMs, baseTs)}`}
          onClear={() => setTimeRange(null)}
        />
      )}
      <button type="button" className="btn filterbar__clear" onClick={resetFilter}>
        全クリア
      </button>
    </div>
  );
}

function Chip({ label, onClear }: { label: string; onClear: () => void }): JSX.Element {
  return (
    <span className="filterbar__chip">
      <span className="filterbar__chip-text">{label}</span>
      <button
        type="button"
        className="filterbar__chip-close"
        onClick={onClear}
        aria-label="この絞り込みを解除"
        title="解除"
      >
        ×
      </button>
    </span>
  );
}
