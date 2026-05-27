import { useEffect, useState } from 'react';
import type { PacketDetail } from '@shared/types';
import { usePcapStore } from '../stores/pcap';
import { ProtocolTree } from './ProtocolTree';
import { HexView } from './HexView';

type Tab = 'tree' | 'hex';

export function DetailPanel(): JSX.Element {
  const filePath = usePcapStore((s) => s.filePath);
  const selectedPacketNum = usePcapStore((s) => s.selectedPacketNum);

  const [detail, setDetail] = useState<PacketDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>('tree');

  useEffect(() => {
    if (!filePath || selectedPacketNum === null) {
      setDetail(null);
      setError(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    void window.api
      .getPacketDetail({ filePath, frameNumber: selectedPacketNum })
      .then((res) => {
        if (cancelled) return;
        if (!res) {
          setError('詳細の取得に失敗しました');
          setDetail(null);
        } else {
          setDetail(res);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : String(err));
          setDetail(null);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [filePath, selectedPacketNum]);

  if (selectedPacketNum === null) {
    return (
      <div className="detail">
        <div className="detail__empty">パケットを選択すると詳細を表示します</div>
      </div>
    );
  }

  return (
    <div className="detail">
      <div className="detail__header">
        <span className="detail__title">Packet #{selectedPacketNum}</span>
        <div className="detail__tabs">
          <button
            type="button"
            className={`detail__tab${tab === 'tree' ? ' detail__tab--active' : ''}`}
            onClick={() => setTab('tree')}
          >
            ProtocolTree
          </button>
          <button
            type="button"
            className={`detail__tab${tab === 'hex' ? ' detail__tab--active' : ''}`}
            onClick={() => setTab('hex')}
          >
            Hex
          </button>
        </div>
      </div>
      <div className="detail__body">
        {loading && <div className="detail__empty">取得中…</div>}
        {!loading && error && <div className="detail__empty">{error}</div>}
        {!loading && !error && detail && (
          tab === 'tree' ? (
            <ProtocolTree tree={detail.tree} />
          ) : (
            <HexView hex={detail.hex} />
          )
        )}
      </div>
    </div>
  );
}
