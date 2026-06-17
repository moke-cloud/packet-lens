import { create } from 'zustand';
import type { AnalysisSummary, Connection, PacketSummary } from '@shared/types';
import type { FilterClickState } from '@shared/filter';

export type ViewKey = 'endpoints' | 'timeline' | 'throughput' | 'packets' | 'errors';

interface FilterRange {
  startMs: number;
  endMs: number;
}

interface PcapState {
  /** サーバー側の解析セッション ID（API 呼び出しに使う） */
  sessionId: string | null;
  /** 表示用のファイル名 */
  fileName: string | null;
  /** アップロード〜解析中フラグ */
  loading: boolean;
  /** アップロード送信進捗 0..1（解析フェーズでは null） */
  uploadProgress: number | null;
  /** 解析済みパケット数（進捗表示） */
  parsedCount: number;
  errorMessage: string | null;
  summary: AnalysisSummary | null;

  view: ViewKey;
  selectedConnId: number | null;
  selectedPacketNum: number | null;
  selectedIp: string | null;
  selectedProtocol: string | null;
  timeRange: FilterRange | null;

  startLoading(fileName: string): void;
  beginUpload(sessionId: string, fileName: string): void;
  setUploadProgress(fraction: number | null): void;
  setParsedCount(count: number): void;
  setSummary(summary: AnalysisSummary): void;
  setError(message: string): void;
  setView(view: ViewKey): void;
  selectConnection(connId: number | null): void;
  selectPacket(num: number | null): void;
  selectIp(ip: string | null): void;
  selectProtocol(proto: string | null): void;
  setTimeRange(range: FilterRange | null): void;
  resetFilter(): void;
  reset(): void;
}

const CLEARED_FILTERS = {
  selectedConnId: null,
  selectedPacketNum: null,
  selectedIp: null,
  selectedProtocol: null,
  timeRange: null,
} as const;

export const usePcapStore = create<PcapState>((set) => ({
  sessionId: null,
  fileName: null,
  loading: false,
  uploadProgress: null,
  parsedCount: 0,
  errorMessage: null,
  summary: null,

  view: 'endpoints',
  selectedConnId: null,
  selectedPacketNum: null,
  selectedIp: null,
  selectedProtocol: null,
  timeRange: null,

  // ファイル選択直後（アップロード開始前）の表示
  startLoading: (fileName) =>
    set({
      fileName,
      loading: true,
      uploadProgress: 0,
      parsedCount: 0,
      errorMessage: null,
      summary: null,
      view: 'endpoints',
      ...CLEARED_FILTERS,
    }),

  beginUpload: (sessionId, fileName) =>
    set({ sessionId, fileName, loading: true, uploadProgress: null, errorMessage: null }),

  setUploadProgress: (fraction) => set({ uploadProgress: fraction }),

  setParsedCount: (count) => set({ parsedCount: count }),

  setSummary: (summary) =>
    set({
      summary,
      loading: false,
      uploadProgress: null,
      errorMessage: null,
      ...CLEARED_FILTERS,
    }),

  setError: (message) => set({ errorMessage: message, loading: false, uploadProgress: null }),

  setView: (view) => set({ view }),

  selectConnection: (connId) =>
    set((s) => ({
      selectedConnId: connId,
      selectedIp: connId !== null ? null : s.selectedIp,
      selectedPacketNum: null,
    })),

  selectPacket: (num) => set({ selectedPacketNum: num }),

  selectIp: (ip) =>
    set((s) => ({ selectedIp: ip, selectedConnId: ip !== null ? null : s.selectedConnId })),

  selectProtocol: (proto) => set({ selectedProtocol: proto }),

  setTimeRange: (range) => set({ timeRange: range }),

  resetFilter: () => set({ ...CLEARED_FILTERS }),

  reset: () =>
    set({
      sessionId: null,
      fileName: null,
      loading: false,
      uploadProgress: null,
      parsedCount: 0,
      errorMessage: null,
      summary: null,
      view: 'endpoints',
      ...CLEARED_FILTERS,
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
