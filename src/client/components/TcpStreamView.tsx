import { useEffect, useState } from 'react';
import type { AnalysisSummary, TcpStreamData } from '@shared/types';
import { usePcapStore } from '../stores/pcap';
import { followTcpStream } from '../api';

interface Props {
  summary: AnalysisSummary;
}

export function TcpStreamView({ summary }: Props): JSX.Element {
  const selectedConnId = usePcapStore((s) => s.selectedConnId);
  const sessionId = usePcapStore((s) => s.sessionId);

  const [data, setData] = useState<TcpStreamData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const conn =
    selectedConnId !== null ? summary.connections[selectedConnId] ?? null : null;

  useEffect(() => {
    if (!sessionId || conn === null || conn.proto !== 'tcp') {
      setData(null);
      return;
    }
    if (conn.tcpStreamIndex === null) {
      setError('tcp.stream が観測されなかったため Follow できません');
      setData(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    void followTcpStream(sessionId, conn.tcpStreamIndex)
      .then((res) => {
        if (cancelled) return;
        if (!res) {
          setError('TCP stream の取得に失敗しました');
          setData(null);
        } else if (res.chunks.length === 0) {
          setError(
            'このコネクションには ASCII ストリームがありません (バイナリ専用、空、または stream index 不一致)',
          );
          setData(res);
        } else {
          setData(res);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : String(err));
          setData(null);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [sessionId, conn]);

  if (conn === null) {
    return (
      <div className="stream__empty">
        Endpoints / Timeline で TCP コネクションを選択すると ASCII ストリームを表示します
      </div>
    );
  }
  if (conn.proto !== 'tcp') {
    return <div className="stream__empty">UDP コネクションはストリーム表示に対応していません</div>;
  }
  if (loading) {
    return <div className="stream__empty">取得中…</div>;
  }
  if (error && !data) {
    return <div className="stream__empty">{error}</div>;
  }
  if (!data || data.chunks.length === 0) {
    return (
      <div className="stream__empty">
        {error ?? 'このコネクションには ASCII ストリームがありません'}
      </div>
    );
  }

  return (
    <div className="stream">
      {data.chunks.map((c, i) => (
        <pre
          key={i}
          className={`stream__chunk stream__chunk--${c.direction}`}
        >
          {c.text || ' '}
        </pre>
      ))}
    </div>
  );
}
