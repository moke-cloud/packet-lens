import { useEffect, useMemo, useRef, useState } from 'react';
import type { AnalysisSummary, ThroughputBin } from '@shared/types';
import { usePcapStore } from '../stores/pcap';
import { formatBitsPerSec, formatRelativeMs } from '../lib/format';

interface Props {
  summary: AnalysisSummary;
}

const PADDING = { left: 56, right: 16, top: 16, bottom: 28 };

export function ThroughputView({ summary }: Props): JSX.Element {
  const timeRange = usePcapStore((s) => s.timeRange);
  const setTimeRange = usePcapStore((s) => s.setTimeRange);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(800);
  const [drag, setDrag] = useState<{ startX: number; curX: number } | null>(null);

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

  const height = 280;
  const bins = summary.throughput.bins;
  const binMs = summary.throughput.binMs;
  const baseTs = summary.startTs || (bins.length > 0 ? bins[0]!.ts : 0);
  const endTs =
    summary.endTs || (bins.length > 0 ? bins[bins.length - 1]!.ts + binMs : baseTs + 1);
  const totalSpan = Math.max(endTs - baseTs, 1);

  const peakBps = useMemo(() => {
    let max = 0;
    for (const b of bins) {
      const bps = (b.bytes * 8) / (binMs / 1000);
      if (bps > max) max = bps;
    }
    return max;
  }, [bins, binMs]);

  const plotWidth = Math.max(width - PADDING.left - PADDING.right, 200);
  const plotHeight = height - PADDING.top - PADDING.bottom;

  function tsToX(ts: number): number {
    return PADDING.left + ((ts - baseTs) / totalSpan) * plotWidth;
  }

  function xToTs(x: number): number {
    return baseTs + ((x - PADDING.left) / plotWidth) * totalSpan;
  }

  function bytesToY(bytes: number): number {
    if (peakBps <= 0) return PADDING.top + plotHeight;
    const bps = (bytes * 8) / (binMs / 1000);
    const ratio = bps / peakBps;
    return PADDING.top + plotHeight - ratio * plotHeight;
  }

  const path = useMemo(() => buildAreaPath(bins, tsToX, bytesToY, plotHeight), [
    bins,
    // tsToX/bytesToY 自体は state を読むので width 依存
    width,
    peakBps,
  ]);

  function onMouseDown(e: React.MouseEvent<SVGSVGElement>): void {
    if (e.button !== 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const x = e.clientX - rect.left;
    if (x < PADDING.left || x > PADDING.left + plotWidth) return;
    setDrag({ startX: x, curX: x });
  }

  function onMouseMove(e: React.MouseEvent<SVGSVGElement>): void {
    if (!drag) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const x = Math.min(
      Math.max(e.clientX - rect.left, PADDING.left),
      PADDING.left + plotWidth,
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

  const yTicks = useMemo(() => computeYTicks(peakBps), [peakBps]);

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
        <div className="view__count">
          peak {formatBitsPerSec(peakBps * (binMs / 1000) / 8, binMs / 1000)}
          {' · '}
          bin {binMs}ms
          {summary.throughput.silentGaps.length > 0 &&
            ` · 無通信区間 ${summary.throughput.silentGaps.length} 件`}
        </div>
      </div>
      <div className="throughput" ref={containerRef}>
        <svg
          width={width}
          height={height}
          onMouseDown={onMouseDown}
          onMouseMove={onMouseMove}
          onMouseUp={onMouseUp}
          onMouseLeave={onMouseUp}
          className="throughput__svg"
        >
          {/* y-grid */}
          {yTicks.map((bps, i) => {
            const y =
              PADDING.top + plotHeight - (peakBps > 0 ? (bps / peakBps) * plotHeight : 0);
            return (
              <g key={i}>
                <line
                  x1={PADDING.left}
                  x2={PADDING.left + plotWidth}
                  y1={y}
                  y2={y}
                  stroke="var(--border)"
                  strokeDasharray="2 4"
                />
                <text
                  x={PADDING.left - 6}
                  y={y}
                  textAnchor="end"
                  dominantBaseline="middle"
                  fontSize={10}
                  fill="var(--text-muted)"
                >
                  {formatBitsPerSec(bps * (binMs / 1000) / 8, binMs / 1000)}
                </text>
              </g>
            );
          })}

          {/* silent gaps */}
          {summary.throughput.silentGaps.map((g, i) => (
            <rect
              key={i}
              x={tsToX(g.startTs)}
              y={PADDING.top}
              width={Math.max(tsToX(g.endTs) - tsToX(g.startTs), 1)}
              height={plotHeight}
              fill="rgba(244,135,113,0.10)"
            />
          ))}

          {/* area path */}
          {path && (
            <path d={path} fill="rgba(86,156,214,0.25)" stroke="var(--accent)" strokeWidth={1} />
          )}

          {/* x-axis */}
          <line
            x1={PADDING.left}
            x2={PADDING.left + plotWidth}
            y1={PADDING.top + plotHeight}
            y2={PADDING.top + plotHeight}
            stroke="var(--border)"
          />
          {computeXTicks(totalSpan, 6).map((tMs, i) => {
            const tx = PADDING.left + (tMs / totalSpan) * plotWidth;
            return (
              <g key={i}>
                <line
                  x1={tx}
                  x2={tx}
                  y1={PADDING.top + plotHeight}
                  y2={PADDING.top + plotHeight + 4}
                  stroke="var(--border)"
                />
                <text
                  x={tx}
                  y={PADDING.top + plotHeight + 14}
                  textAnchor="middle"
                  fontSize={10}
                  fill="var(--text-muted)"
                >
                  {labelMs(tMs)}
                </text>
              </g>
            );
          })}

          {/* current range */}
          {timeRange && (
            <rect
              x={tsToX(timeRange.startMs)}
              y={PADDING.top}
              width={Math.max(tsToX(timeRange.endMs) - tsToX(timeRange.startMs), 1)}
              height={plotHeight}
              fill="rgba(86,156,214,0.10)"
              stroke="rgba(86,156,214,0.55)"
              strokeDasharray="3 3"
            />
          )}

          {drag && (
            <rect
              x={Math.min(drag.startX, drag.curX)}
              y={PADDING.top}
              width={Math.abs(drag.curX - drag.startX)}
              height={plotHeight}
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

function buildAreaPath(
  bins: ThroughputBin[],
  tsToX: (ts: number) => number,
  bytesToY: (bytes: number) => number,
  plotHeight: number,
): string | null {
  if (bins.length === 0) return null;
  const bottom = PADDING.top + plotHeight;
  const parts: string[] = [];
  parts.push(`M ${tsToX(bins[0]!.ts).toFixed(2)} ${bottom.toFixed(2)}`);
  for (const b of bins) {
    parts.push(`L ${tsToX(b.ts).toFixed(2)} ${bytesToY(b.bytes).toFixed(2)}`);
  }
  parts.push(`L ${tsToX(bins[bins.length - 1]!.ts).toFixed(2)} ${bottom.toFixed(2)} Z`);
  return parts.join(' ');
}

function computeYTicks(peakBps: number): number[] {
  if (peakBps <= 0) return [0];
  return [0, peakBps * 0.25, peakBps * 0.5, peakBps * 0.75, peakBps];
}

function computeXTicks(totalMs: number, count: number): number[] {
  const step = totalMs / count;
  const ticks: number[] = [];
  for (let i = 0; i <= count; i++) ticks.push(step * i);
  return ticks;
}

function labelMs(ms: number): string {
  if (ms < 1000) return `${ms.toFixed(0)}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}
