// pcap 解析のオーケストレーション: tshark (-T ek) ストリームを Aggregator に流し込み、
// 進捗を通知しつつ AnalysisSummary を組み立てる。SSE 切断時に abort できるハンドルを返す。
import type { AnalysisSummary } from '../shared/types';
import { runTshark } from './tshark/runner';
import { Aggregator } from './pcap/aggregator';
import { flattenEkLayers } from './pcap/ek-field';

/** 進捗通知の間隔（パケット数）。 */
const PROGRESS_EVERY = 5000;

export interface AnalyzeOptions {
  binaryPath: string;
  pcapPath: string;
  /** summary.filePath に入れる表示名（サーバー実パスは漏らさない）。 */
  displayName: string;
  fileSize: number;
  timeoutMs: number;
  maxPackets: number;
  onProgress?: (parsed: number) => void;
}

export interface AnalyzeHandle {
  promise: Promise<AnalysisSummary>;
  abort: () => void;
}

export function analyze(opts: AnalyzeOptions): AnalyzeHandle {
  const startedAt = Date.now();
  const agg = new Aggregator();
  let count = 0;

  const handle = runTshark(
    {
      binaryPath: opts.binaryPath,
      pcapPath: opts.pcapPath,
      timeoutMs: opts.timeoutMs,
      maxPackets: opts.maxPackets,
    },
    (ev) => {
      agg.onPacket(flattenEkLayers(ev.layers));
      count++;
      if (opts.onProgress && count % PROGRESS_EVERY === 0) opts.onProgress(count);
    },
  );

  const promise = handle.done.then((res) => {
    const parseSec = (Date.now() - startedAt) / 1000;
    const summary = agg.finalize(opts.displayName, opts.fileSize, parseSec);
    // tshark 側で打ち切った場合も truncated を立てる
    summary.truncated = summary.truncated || res.truncated;
    return summary;
  });

  return { promise, abort: handle.abort };
}
