import { create } from 'zustand';
import type { AnalysisSummary, Connection, PacketSummary } from '@shared/types';
import type { FilterClickState } from '@shared/filter';

export type ViewKey = 'endpoints' | 'timeline' | 'throughput' | 'packets' | 'errors';

interface FilterRange {
  startMs: number;
  endMs: number;
}

interface PcapState {
  filePath: string | null;
  loading: boolean;
  errorMessage: string | null;
  summary: AnalysisSummary | null;

  view: ViewKey;
  selectedConnId: number | null;
  selectedPacketNum: number | null;
  selectedIp: string | null;
  selectedProtocol: string | null;
  timeRange: FilterRange | null;

  setLoading(loading: boolean): void;
  setSummary(filePath: string, summary: AnalysisSummary): void;
  setError(filePath: string | null, message: string): void;
  setView(view: ViewKey): void;
  selectConnection(connId: number | null): void;
  selectPacket(num: number | null): void;
  selectIp(ip: string | null): void;
  selectProtocol(proto: string | null): void;
  setTimeRange(range: FilterRange | null): void;
  resetFilter(): void;
  reset(): void;
}

export const usePcapStore = create<PcapState>((set) => ({
  filePath: null,
  loading: false,
  errorMessage: null,
  summary: null,

  view: 'endpoints',
  selectedConnId: null,
  selectedPacketNum: null,
  selectedIp: null,
  selectedProtocol: null,
  timeRange: null,

  setLoading: (loading) =>
    set({ loading, errorMessage: loading ? null : undefined }),

  setSummary: (filePath, summary) =>
    set({
      filePath,
      summary,
      loading: false,
      errorMessage: null,
      selectedConnId: null,
      selectedPacketNum: null,
      selectedIp: null,
      selectedProtocol: null,
      timeRange: null,
    }),

  setError: (filePath, message) =>
    set({ filePath, errorMessage: message, loading: false }),

  setView: (view) => set({ view }),

  selectConnection: (connId) =>
    set((s) => ({
      selectedConnId: connId,
      // 接続を選んだら IP 単独フィルタはクリア（重複防止）
      selectedIp: connId !== null ? null : s.selectedIp,
      selectedPacketNum: null,
    })),

  selectPacket: (num) => set({ selectedPacketNum: num }),

  selectIp: (ip) =>
    set({ selectedIp: ip, selectedConnId: ip !== null ? null : undefined }),

  selectProtocol: (proto) => set({ selectedProtocol: proto }),

  setTimeRange: (range) => set({ timeRange: range }),

  resetFilter: () =>
    set({
      selectedConnId: null,
      selectedPacketNum: null,
      selectedIp: null,
      selectedProtocol: null,
      timeRange: null,
    }),

  reset: () =>
    set({
      filePath: null,
      loading: false,
      errorMessage: null,
      summary: null,
      view: 'endpoints',
      selectedConnId: null,
      selectedPacketNum: null,
      selectedIp: null,
      selectedProtocol: null,
      timeRange: null,
    }),
}));

/** 現在のフィルタ条件で AnalysisSummary を絞り込み、表示用パケット配列を返す */
export function filterPackets(
  summary: AnalysisSummary,
  state: {
    selectedConnId: number | null;
    selectedIp: string | null;
    selectedProtocol: string | null;
    timeRange: FilterRange | null;
  },
): PacketSummary[] {
  const { selectedConnId, selectedIp, selectedProtocol, timeRange } = state;
  if (
    selectedConnId === null &&
    selectedIp === null &&
    selectedProtocol === null &&
    timeRange === null
  ) {
    return summary.packets;
  }
  return summary.packets.filter((p) => {
    if (selectedConnId !== null && p.connId !== selectedConnId) return false;
    if (selectedIp !== null && p.src !== selectedIp && p.dst !== selectedIp) {
      return false;
    }
    if (selectedProtocol !== null && p.proto !== selectedProtocol) return false;
    if (timeRange !== null) {
      if (p.ts < timeRange.startMs || p.ts > timeRange.endMs) return false;
    }
    return true;
  });
}

/** Store の絞り込み状態 → buildDisplayFilter に渡す形式に変換 */
export function toFilterClickState(
  summary: AnalysisSummary | null,
  state: {
    selectedConnId: number | null;
    selectedIp: string | null;
    selectedProtocol: string | null;
    timeRange: FilterRange | null;
  },
): FilterClickState {
  let connection: Connection | null = null;
  if (state.selectedConnId !== null && summary) {
    connection = summary.connections[state.selectedConnId] ?? null;
  }
  return {
    connection,
    ip: state.selectedIp,
    protocol: state.selectedProtocol,
    timeRange: state.timeRange,
  };
}
