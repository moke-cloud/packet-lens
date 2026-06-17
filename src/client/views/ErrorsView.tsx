import { useMemo } from 'react';
import type { AnalysisSummary, ErrorRecord } from '@shared/types';
import { usePcapStore } from '../stores/pcap';

interface Props {
  summary: AnalysisSummary;
}

const SEVERITY_ORDER: Record<ErrorRecord['severity'], number> = {
  critical: 0,
  high: 1,
  medium: 2,
};

const SEVERITY_LABEL: Record<ErrorRecord['severity'], string> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
};

export function ErrorsView({ summary }: Props): JSX.Element {
  const selectPacket = usePcapStore((s) => s.selectPacket);
  const selectConnection = usePcapStore((s) => s.selectConnection);
  const setView = usePcapStore((s) => s.setView);

  const sorted = useMemo(() => {
    const items = summary.errors.slice();
    items.sort(
      (a, b) =>
        SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.id - b.id,
    );
    return items;
  }, [summary.errors]);

  if (sorted.length === 0) {
    return (
      <div className="errors__empty">
        異常は検出されませんでした 🎉 (DNS error / TCP RST / 再送 / TLS Alert / HTTP 4xx5xx / ICMP unreachable)
      </div>
    );
  }

  function jumpToPacket(err: ErrorRecord): void {
    if (err.connId !== null) selectConnection(err.connId);
    if (err.num !== null) {
      selectPacket(err.num);
      setView('packets');
    }
  }

  return (
    <div className="errors">
      {sorted.map((e) => (
        <div
          key={e.id}
          className={`errors__card errors__card--${e.severity}`}
          onClick={() => jumpToPacket(e)}
          title={e.num !== null ? 'クリックでパケットへ' : ''}
          style={{ cursor: e.num !== null ? 'pointer' : 'default' }}
        >
          <div className="errors__head">
            <span className={`errors__sev errors__sev--${e.severity}`}>
              {SEVERITY_LABEL[e.severity]}
            </span>
            <span className="errors__kind">{e.kind}</span>
            {e.num !== null && <span className="errors__num">#{e.num}</span>}
          </div>
          <div className="errors__msg">{e.message}</div>
        </div>
      ))}
    </div>
  );
}
