import { useEffect, useMemo, useRef, useState } from 'react';
import { FixedSizeList, type ListChildComponentProps } from 'react-window';
import type { AnalysisSummary, PacketSummary } from '@shared/types';
import { PacketFlag } from '@shared/types';
import { usePcapStore, filterPackets } from '../stores/pcap';
import { formatRelativeMs } from '../lib/format';

interface Props {
  summary: AnalysisSummary;
}

const ROW_HEIGHT = 22;

interface RowData {
  packets: PacketSummary[];
  selectedNum: number | null;
  baseTs: number;
  onSelect: (num: number) => void;
}

export function PacketList({ summary }: Props): JSX.Element {
  const selectedConnId = usePcapStore((s) => s.selectedConnId);
  const selectedIp = usePcapStore((s) => s.selectedIp);
  const selectedProtocol = usePcapStore((s) => s.selectedProtocol);
  const timeRange = usePcapStore((s) => s.timeRange);
  const selectedPacketNum = usePcapStore((s) => s.selectedPacketNum);
  const selectPacket = usePcapStore((s) => s.selectPacket);

  const filtered = useMemo(
    () =>
      filterPackets(summary, {
        selectedConnId,
        selectedIp,
        selectedProtocol,
        timeRange,
      }),
    [summary, selectedConnId, selectedIp, selectedProtocol, timeRange],
  );

  const baseTs = summary.startTs || 0;
  const listRef = useRef<FixedSizeList | null>(null);

  useEffect(() => {
    if (selectedPacketNum === null || !listRef.current) return;
    const idx = filtered.findIndex((p) => p.num === selectedPacketNum);
    if (idx >= 0) listRef.current.scrollToItem(idx, 'smart');
  }, [selectedPacketNum, filtered]);

  const data: RowData = useMemo(
    () => ({
      packets: filtered,
      selectedNum: selectedPacketNum,
      baseTs,
      onSelect: (num: number) => selectPacket(num),
    }),
    [filtered, selectedPacketNum, baseTs, selectPacket],
  );

  return (
    <div className="packetlist">
      <div className="packetlist__header">
        <div className="packetlist__col packetlist__col--num">#</div>
        <div className="packetlist__col packetlist__col--time">Time</div>
        <div className="packetlist__col packetlist__col--addr">Source</div>
        <div className="packetlist__col packetlist__col--addr">Destination</div>
        <div className="packetlist__col packetlist__col--proto">Proto</div>
        <div className="packetlist__col packetlist__col--len">Len</div>
        <div className="packetlist__col packetlist__col--info">Info</div>
      </div>
      <div className="packetlist__body">
        {summary.truncated && (
          <div className="packetlist__truncated">
            パケット数が多いため、表示は先頭 {summary.maxPackets.toLocaleString()} 件に制限されています
            (全 {summary.packetCount.toLocaleString()} 件中)
          </div>
        )}
        <AutoSizer>
          {(size) => (
            <FixedSizeList
              ref={listRef}
              height={size.height}
              width={size.width}
              itemCount={filtered.length}
              itemSize={ROW_HEIGHT}
              itemData={data}
              overscanCount={20}
            >
              {Row}
            </FixedSizeList>
          )}
        </AutoSizer>
      </div>
    </div>
  );
}

function Row({ index, style, data }: ListChildComponentProps<RowData>): JSX.Element {
  const p = data.packets[index]!;
  const selected = data.selectedNum === p.num;
  const isWarn =
    (p.flags &
      (PacketFlag.Retransmission |
        PacketFlag.Reset |
        PacketFlag.SynOnly |
        PacketFlag.TlsAlert |
        PacketFlag.HttpError |
        PacketFlag.DnsError |
        PacketFlag.IcmpUnreachable)) !==
    0;
  const cls = [
    'packetlist__row',
    selected ? 'packetlist__row--selected' : '',
    isWarn ? 'packetlist__row--warn' : '',
  ]
    .filter(Boolean)
    .join(' ');
  return (
    <div style={style} className={cls} onClick={() => data.onSelect(p.num)}>
      <div className="packetlist__col packetlist__col--num">{p.num}</div>
      <div className="packetlist__col packetlist__col--time">
        {formatRelativeMs(p.ts, data.baseTs)}
      </div>
      <div className="packetlist__col packetlist__col--addr" title={p.src}>
        {p.src}
      </div>
      <div className="packetlist__col packetlist__col--addr" title={p.dst}>
        {p.dst}
      </div>
      <div className="packetlist__col packetlist__col--proto">{p.proto}</div>
      <div className="packetlist__col packetlist__col--len">{p.len}</div>
      <div className="packetlist__col packetlist__col--info" title={p.info}>
        {p.info}
      </div>
    </div>
  );
}

function AutoSizer({
  children,
}: {
  children: (size: { width: number; height: number }) => React.ReactNode;
}): JSX.Element {
  const ref = useRef<HTMLDivElement | null>(null);
  const [size, setSize] = useState<{ width: number; height: number }>({
    width: 0,
    height: 0,
  });

  useEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const obs = new ResizeObserver((entries) => {
      for (const e of entries) {
        if (e.contentRect) {
          setSize({
            width: Math.floor(e.contentRect.width),
            height: Math.floor(e.contentRect.height),
          });
        }
      }
    });
    obs.observe(el);
    return () => obs.disconnect();
  }, []);

  return (
    <div ref={ref} className="autosizer">
      {size.width > 0 && size.height > 0 ? children(size) : null}
    </div>
  );
}
