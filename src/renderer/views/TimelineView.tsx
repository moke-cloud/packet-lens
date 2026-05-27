import { useEffect, useMemo, useRef, useState } from 'react';
import type { AnalysisSummary, Connection, TimelineEvent } from '@shared/types';
import { usePcapStore } from '../stores/pcap';
import { formatRelativeMs, hostnameOrIp } from '../lib/format';

interface Props {
  summary: AnalysisSummary;
}

const ROW_HEIGHT = 22;
const ROW_PADDING = 6;
const LEFT_LABEL_WIDTH = 220;
const RIGHT_PADDING = 16;
const TOP_AXIS_HEIGHT = 24;

export function TimelineView({ summary }: Props): JSX.Element {
  const selectedConnId = usePcapStore((s) => s.selectedConnId);
  const selectConnection = usePcapStore((s) => s.selectConnection);
  const timeRange = usePcapStore((s) => s.timeRange);
  const setTimeRange = usePcapStore((s) => s.setTimeRange);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const [drag, setDrag] = useState<{ startX: number; curX: number } | null>(null);
  const [width, setWidth] = useState(800);

  const conns = useMemo(() => {
    return summary.connections.slice().sort((a, b) => a.firstTs - b.firstTs);
  }, [summary.connections]);

  const baseTs = summary.startTs || 0;
  const endTs = summary.endTs || baseTs + 1;
  const totalSpan = Math.max(endTs - baseTs, 1);

  const ipToHost = useMemo(() => {
    const m = new Map<string, string>();
    for (const a of summary.dns) m.set(a.ip, a.hostname);
    return m;
  }, [summary.dns]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const obs = new ResizeObserver((entries) => {
      for (const e of entries) {
        if (e.contentRect) setWidth(Math.floor(e.contentRect.width));
      }
    });
    obs.observe(el);
    return () => obs.disconnect();
  }, []);

  const plotWidth = Math.max(width - LEFT_LABEL_WIDTH - RIGHT_PADDING, 200);
  const height = TOP_AXIS_HEIGHT + conns.length * ROW_HEIGHT + ROW_PADDING * 2;

  function tsToX(ts: number): number {
    const ratio = (ts - baseTs) / totalSpan;
    return LEFT_LABEL_WIDTH + plotWidth * ratio;
  }

  function xToTs(x: number): number {
    const ratio = (x - LEFT_LABEL_WIDTH) / plotWidth;
    return baseTs + totalSpan * ratio;
  }

  function onMouseDown(e: React.MouseEvent<SVGSVGElement>): void {
    if (e.button !== 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const x = e.clientX - rect.left;
    if (x < LEFT_LABEL_WIDTH) return;
    setDrag({ startX: x, curX: x });
  }

  function onMouseMove(e: React.MouseEvent<SVGSVGElement>): void {
    if (!drag) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const x = Math.min(
      Math.max(e.clientX - rect.left, LEFT_LABEL_WIDTH),
      LEFT_LABEL_WIDTH + plotWidth,
    );
    setDrag({ ...drag, curX: x });
  }

  function onMouseUp(): void {
    if (!drag) return;
    const [a, b] =
      drag.startX < drag.curX ? [drag.startX, drag.curX] : [drag.curX, drag.startX];
    if (Math.abs(b - a) < 4) {
      setDrag(null);
      return;
    }
    setTimeRange({ startMs: xToTs(a), endMs: xToTs(b) });
    setDrag(null);
  }

  function clearRange(): void {
    setTimeRange(null);
  }

  return (
    <div className="view">
      <div className="view__toolbar">
        <span className="view__hint">時間範囲をドラッグで絞り込み</span>
        {timeRange && (
          <>
            <span className="view__chip">
              {formatRelativeMs(timeRange.startMs, baseTs)} 〜{' '}
              {formatRelativeMs(timeRange.endMs, baseTs)}
            </span>
            <button type="button" className="btn" onClick={clearRange}>
              範囲解除
            </button>
          </>
        )}
        <div className="view__count">{conns.length} connections</div>
      </div>
      <div className="timeline" ref={containerRef}>
        <svg
          width={width}
          height={height}
          onMouseDown={onMouseDown}
          onMouseMove={onMouseMove}
          onMouseUp={onMouseUp}
          onMouseLeave={onMouseUp}
          className="timeline__svg"
        >
          <TimelineAxis
            x0={LEFT_LABEL_WIDTH}
            width={plotWidth}
            totalSpan={totalSpan}
            y={TOP_AXIS_HEIGHT - 4}
          />

          {timeRange && (
            <rect
              x={tsToX(timeRange.startMs)}
              y={TOP_AXIS_HEIGHT}
              width={Math.max(tsToX(timeRange.endMs) - tsToX(timeRange.startMs), 1)}
              height={height - TOP_AXIS_HEIGHT}
              fill="rgba(86,156,214,0.10)"
              stroke="rgba(86,156,214,0.55)"
              strokeDasharray="3 3"
            />
          )}

          {conns.map((c, idx) => {
            const y = TOP_AXIS_HEIGHT + ROW_PADDING + idx * ROW_HEIGHT;
            return (
              <TimelineRow
                key={c.id}
                conn={c}
                y={y}
                x1={tsToX(c.firstTs)}
                x2={tsToX(c.lastTs)}
                selected={selectedConnId === c.id}
                label={
                  hostnameOrIp(c.src, ipToHost) + ' → ' + hostnameOrIp(c.dst, ipToHost)
                }
                tsToX={tsToX}
                onClick={() => selectConnection(c.id)}
              />
            );
          })}

          {drag && (
            <rect
              x={Math.min(drag.startX, drag.curX)}
              y={TOP_AXIS_HEIGHT}
              width={Math.abs(drag.curX - drag.startX)}
              height={height - TOP_AXIS_HEIGHT}
              fill="rgba(255,255,255,0.06)"
              stroke="rgba(255,255,255,0.25)"
              strokeDasharray="3 3"
            />
          )}
        </svg>
      </div>
    </div>
  );
}

interface TimelineRowProps {
  conn: Connection;
  y: number;
  x1: number;
  x2: number;
  selected: boolean;
  label: string;
  tsToX: (ts: number) => number;
  onClick: () => void;
}

function TimelineRow({
  conn,
  y,
  x1,
  x2,
  selected,
  label,
  tsToX,
  onClick,
}: TimelineRowProps): JSX.Element {
  const barColor =
    conn.status === 'reset'
      ? 'var(--error)'
      : conn.status === 'syn_only'
        ? 'var(--error)'
        : conn.status === 'retx'
          ? 'var(--warn)'
          : conn.status === 'unidir'
            ? 'var(--text-muted)'
            : 'var(--ok)';

  return (
    <g onClick={onClick} className="timeline__row" style={{ cursor: 'pointer' }}>
      <rect
        x={0}
        y={y - 11}
        width={9999}
        height={ROW_HEIGHT}
        fill={selected ? 'rgba(86,156,214,0.15)' : 'transparent'}
      />
      <text
        x={LEFT_LABEL_WIDTH - 8}
        y={y}
        textAnchor="end"
        fontSize={11}
        fill="var(--text-dim)"
        dominantBaseline="middle"
        className="timeline__label"
      >
        {label}
      </text>
      <line
        x1={Math.min(x1, x2)}
        x2={Math.max(x1, x2, x1 + 1)}
        y1={y}
        y2={y}
        stroke={barColor}
        strokeWidth={2}
        strokeLinecap="round"
      />
      {conn.events.map((ev, i) => (
        <EventMark key={i} ev={ev} x={tsToX(ev.ts)} y={y} />
      ))}
    </g>
  );
}

function EventMark({
  ev,
  x,
  y,
}: {
  ev: TimelineEvent;
  x: number;
  y: number;
}): JSX.Element | null {
  switch (ev.kind) {
    case 'syn':
      return (
        <polygon
          points={`${x},${y - 6} ${x - 4},${y + 4} ${x + 4},${y + 4}`}
          fill="#569cd6"
        />
      );
    case 'syn_ack':
      return (
        <polygon
          points={`${x},${y - 6} ${x - 4},${y + 4} ${x + 4},${y + 4}`}
          fill="#4ec9b0"
        />
      );
    case 'fin':
      return <rect x={x - 3} y={y - 4} width={6} height={8} fill="#888" />;
    case 'rst':
      return (
        <line x1={x} x2={x} y1={y - 7} y2={y + 7} stroke="var(--error)" strokeWidth={2} />
      );
    case 'retx':
      return <circle cx={x} cy={y} r={3} fill="var(--warn)" />;
    case 'data':
      return null;
  }
}

function TimelineAxis({
  x0,
  width,
  totalSpan,
  y,
}: {
  x0: number;
  width: number;
  totalSpan: number;
  y: number;
}): JSX.Element {
  const ticks = computeTicks(totalSpan, 8);
  return (
    <g>
      <line x1={x0} x2={x0 + width} y1={y} y2={y} stroke="var(--border)" />
      {ticks.map((tMs, i) => {
        const tx = x0 + (tMs / totalSpan) * width;
        return (
          <g key={i}>
            <line x1={tx} x2={tx} y1={y - 4} y2={y} stroke="var(--border)" />
            <text
              x={tx}
              y={y - 6}
              fontSize={10}
              fill="var(--text-muted)"
              textAnchor="middle"
            >
              {labelMs(tMs)}
            </text>
          </g>
        );
      })}
    </g>
  );
}

function computeTicks(totalMs: number, count: number): number[] {
  const step = totalMs / count;
  const ticks: number[] = [];
  for (let i = 0; i <= count; i++) ticks.push(step * i);
  return ticks;
}

function labelMs(ms: number): string {
  if (ms < 1000) return `${ms.toFixed(0)}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}
