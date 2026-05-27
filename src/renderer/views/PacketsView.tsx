import { useState } from 'react';
import type { AnalysisSummary } from '@shared/types';
import { PacketList } from '../components/PacketList';
import { DetailPanel } from '../components/DetailPanel';
import { HttpRequestCard } from '../components/HttpRequestCard';
import { TcpStreamView } from '../components/TcpStreamView';

interface Props {
  summary: AnalysisSummary;
}

type SidePanel = 'detail' | 'http' | 'stream';

export function PacketsView({ summary }: Props): JSX.Element {
  const [side, setSide] = useState<SidePanel>('detail');

  return (
    <div className="packetsview">
      <div className="packetsview__top">
        <PacketList summary={summary} />
      </div>
      <div className="packetsview__split" />
      <div className="packetsview__bottom">
        <div className="packetsview__tabs">
          <button
            type="button"
            className={`detail__tab${side === 'detail' ? ' detail__tab--active' : ''}`}
            onClick={() => setSide('detail')}
          >
            詳細
          </button>
          <button
            type="button"
            className={`detail__tab${side === 'http' ? ' detail__tab--active' : ''}`}
            onClick={() => setSide('http')}
          >
            HTTP ({summary.http.length})
          </button>
          <button
            type="button"
            className={`detail__tab${side === 'stream' ? ' detail__tab--active' : ''}`}
            onClick={() => setSide('stream')}
          >
            Follow Stream
          </button>
        </div>
        <div className="packetsview__panel">
          {side === 'detail' && <DetailPanel />}
          {side === 'http' && <HttpRequestCard summary={summary} />}
          {side === 'stream' && <TcpStreamView summary={summary} />}
        </div>
      </div>
    </div>
  );
}
