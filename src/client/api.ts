// サーバー API クライアント（fetch / XHR / EventSource）。
import type {
  AnalysisSummary,
  HealthResponse,
  PacketDetail,
  TcpStreamData,
  UploadResponse,
} from '@shared/types';

const BASE = '/api';

async function parseError(res: Response, fallback: string): Promise<string> {
  try {
    const j = await res.json();
    if (j && typeof j.error === 'string') return j.error;
  } catch {
    /* ignore */
  }
  return `${fallback} (${res.status})`;
}

export async function checkHealth(): Promise<HealthResponse> {
  const res = await fetch(`${BASE}/health`);
  if (!res.ok) throw new Error(await parseError(res, 'health check failed'));
  return (await res.json()) as HealthResponse;
}

/** pcap をアップロードしてセッションを作成する。XHR で送信進捗を通知できる。 */
export function uploadPcap(
  file: File,
  onUploadProgress?: (loaded: number, total: number) => void,
): Promise<UploadResponse> {
  return new Promise<UploadResponse>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const form = new FormData();
    form.append('file', file, file.name);
    xhr.open('POST', `${BASE}/pcap`);
    xhr.responseType = 'text';
    xhr.upload.onprogress = (e): void => {
      if (onUploadProgress && e.lengthComputable) onUploadProgress(e.loaded, e.total);
    };
    xhr.onload = (): void => {
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve(JSON.parse(xhr.responseText) as UploadResponse);
        } catch {
          reject(new Error('サーバー応答の解析に失敗しました'));
        }
        return;
      }
      let msg = `アップロードに失敗しました (${xhr.status})`;
      try {
        const j = JSON.parse(xhr.responseText);
        if (j && typeof j.error === 'string') msg = j.error;
      } catch {
        /* ignore */
      }
      reject(new Error(msg));
    };
    xhr.onerror = (): void => reject(new Error('ネットワークエラー: サーバーに接続できません'));
    xhr.send(form);
  });
}

export interface ParseSubscription {
  close(): void;
}

export interface ParseHandlers {
  onProgress?: (parsed: number) => void;
  onSummary: (summary: AnalysisSummary) => void;
  onError: (message: string) => void;
}

/** 解析の進捗・完了を SSE で購読する。summary / failed 受信で自動的にクローズする。 */
export function subscribeParse(sessionId: string, handlers: ParseHandlers): ParseSubscription {
  const es = new EventSource(`${BASE}/pcap/${encodeURIComponent(sessionId)}/events`);
  let settled = false;

  es.addEventListener('progress', (e) => {
    try {
      const d = JSON.parse((e as MessageEvent).data) as { parsed: number };
      handlers.onProgress?.(d.parsed);
    } catch {
      /* ignore malformed */
    }
  });

  es.addEventListener('summary', (e) => {
    settled = true;
    es.close();
    try {
      const summary = JSON.parse((e as MessageEvent).data) as AnalysisSummary;
      handlers.onSummary(summary);
    } catch {
      handlers.onError('解析結果の取得に失敗しました');
    }
  });

  es.addEventListener('failed', (e) => {
    settled = true;
    es.close();
    let message = '解析に失敗しました';
    try {
      const d = JSON.parse((e as MessageEvent).data) as { message?: string };
      if (d.message) message = d.message;
    } catch {
      /* ignore */
    }
    handlers.onError(message);
  });

  // 接続レベルのエラー（named イベントではない）。再接続ループを避けてクローズする。
  es.onerror = (): void => {
    if (settled) return;
    settled = true;
    es.close();
    handlers.onError('サーバーとの接続が切れました');
  };

  return {
    close: () => {
      settled = true;
      es.close();
    },
  };
}

export async function getPacketDetail(
  sessionId: string,
  frameNumber: number,
): Promise<PacketDetail> {
  const res = await fetch(
    `${BASE}/pcap/${encodeURIComponent(sessionId)}/packet/${frameNumber}`,
  );
  if (!res.ok) throw new Error(await parseError(res, '詳細の取得に失敗しました'));
  return (await res.json()) as PacketDetail;
}

export async function followTcpStream(
  sessionId: string,
  streamIndex: number,
): Promise<TcpStreamData> {
  const res = await fetch(
    `${BASE}/pcap/${encodeURIComponent(sessionId)}/stream/${streamIndex}`,
  );
  if (!res.ok) throw new Error(await parseError(res, 'TCP stream の取得に失敗しました'));
  return (await res.json()) as TcpStreamData;
}

/** 絞り込み結果を pcapng として保存（ブラウザのダウンロードを発火）。 */
export async function saveFilteredPcap(
  sessionId: string,
  displayFilter: string,
  suggestedName: string,
): Promise<void> {
  const res = await fetch(`${BASE}/pcap/${encodeURIComponent(sessionId)}/save-filtered`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ displayFilter }),
  });
  if (!res.ok) throw new Error(await parseError(res, '保存に失敗しました'));
  const blob = await res.blob();
  triggerDownload(blob, suggestedName);
}

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // revoke を少し遅らせる（一部ブラウザで即時 revoke するとダウンロードが中断される）
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/** セッション（サーバー上の一時ファイル）を破棄する。アプリ内の明示クリーンアップ用。 */
export function deleteSession(sessionId: string): void {
  void fetch(`${BASE}/pcap/${encodeURIComponent(sessionId)}`, {
    method: 'DELETE',
    keepalive: true,
  }).catch(() => undefined);
}

/**
 * タブクローズ等の unload 経路でセッションを解放する。
 * fetch は unload でキャンセルされやすいので、生き残る navigator.sendBeacon を優先。
 */
export function releaseSession(sessionId: string): void {
  const url = `${BASE}/pcap/${encodeURIComponent(sessionId)}/release`;
  try {
    if (
      typeof navigator.sendBeacon === 'function' &&
      navigator.sendBeacon(url, new Blob([], { type: 'text/plain' }))
    ) {
      return;
    }
  } catch {
    /* fall through */
  }
  void fetch(url, { method: 'POST', keepalive: true }).catch(() => undefined);
}
