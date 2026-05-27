import { useMemo } from 'react';
import type { AnalysisSummary, HttpExchange } from '@shared/types';
import { usePcapStore } from '../stores/pcap';

interface Props {
  summary: AnalysisSummary;
}

export function HttpRequestCard({ summary }: Props): JSX.Element {
  const selectPacket = usePcapStore((s) => s.selectPacket);
  const selectedConnId = usePcapStore((s) => s.selectedConnId);

  const exchanges = useMemo(() => {
    if (selectedConnId === null) return summary.http;
    // ストリーム単位で絞り込み (connId 経由ではない: HttpExchange に connId は無いので
    // 厳密フィルタは諦め、Endpoints 選択時は req/res の reqNum が同 connection に含まれる
    // packets の num と一致するもののみを返す)
    const numsInConn = new Set<number>();
    for (const p of summary.packets) {
      if (p.connId === selectedConnId) numsInConn.add(p.num);
    }
    return summary.http.filter(
      (h) => numsInConn.has(h.reqNum) || (h.resNum !== null && numsInConn.has(h.resNum)),
    );
  }, [summary.http, summary.packets, selectedConnId]);

  if (exchanges.length === 0) {
    return (
      <div className="http__empty">
        この pcap に HTTP リクエスト/レスポンスは含まれていません
      </div>
    );
  }

  return (
    <div className="http">
      {exchanges.map((ex) => (
        <Card key={ex.id} ex={ex} onJump={(num) => selectPacket(num)} />
      ))}
    </div>
  );
}

function Card({
  ex,
  onJump,
}: {
  ex: HttpExchange;
  onJump: (num: number) => void;
}): JSX.Element {
  const statusCls =
    ex.status === null
      ? 'http__status--pending'
      : ex.status >= 500
        ? 'http__status--err'
        : ex.status >= 400
          ? 'http__status--warn'
          : 'http__status--ok';
  return (
    <div className="http__card">
      <div className="http__line">
        <button
          type="button"
          className="http__num linklike"
          onClick={() => onJump(ex.reqNum)}
        >
          #{ex.reqNum}
        </button>
        <span className="http__method">{ex.method}</span>
        <span className="http__uri" title={ex.uri}>
          {ex.host ? `${ex.host}${ex.uri}` : ex.uri}
        </span>
      </div>
      <div className="http__line http__line--res">
        {ex.resNum !== null ? (
          <>
            <button
              type="button"
              className="http__num linklike"
              onClick={() => onJump(ex.resNum!)}
            >
              #{ex.resNum}
            </button>
            <span className={`http__status ${statusCls}`}>
              {ex.status ?? '?'}
            </span>
            {ex.contentType && (
              <span className="http__ctype">{ex.contentType}</span>
            )}
          </>
        ) : (
          <span className="http__status http__status--pending">no response</span>
        )}
      </div>
    </div>
  );
}
