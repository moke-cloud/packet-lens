import { useCallback, useEffect, useRef, useState } from 'react';
import type { TsharkStatus } from '@shared/types';
import { ServerNotReady } from './components/TsharkMissingDialog';
import { TabBar } from './components/TabBar';
import { FilterBar } from './components/FilterBar';
import { EndpointsView } from './views/EndpointsView';
import { TimelineView } from './views/TimelineView';
import { ThroughputView } from './views/ThroughputView';
import { PacketsView } from './views/PacketsView';
import { ErrorsView } from './views/ErrorsView';
import { usePcapStore, toFilterClickState } from './stores/pcap';
import { buildDisplayFilter } from '@shared/filter';
import {
  checkHealth,
  uploadPcap,
  subscribeParse,
  saveFilteredPcap,
  deleteSession,
  releaseSession,
  type ParseSubscription,
} from './api';

export function App(): JSX.Element {
  const [tshark, setTshark] = useState<TsharkStatus | null>(null);
  const [ready, setReady] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const subRef = useRef<ParseSubscription | null>(null);
  const dragDepth = useRef(0);

  const loading = usePcapStore((s) => s.loading);
  const summary = usePcapStore((s) => s.summary);
  const errorMessage = usePcapStore((s) => s.errorMessage);
  const fileName = usePcapStore((s) => s.fileName);
  const uploadProgress = usePcapStore((s) => s.uploadProgress);
  const parsedCount = usePcapStore((s) => s.parsedCount);
  const view = usePcapStore((s) => s.view);
  const setView = usePcapStore((s) => s.setView);

  useEffect(() => {
    checkHealth()
      .then((h) => setTshark(h.tshark))
      .catch(() =>
        setTshark({
          found: false,
          path: null,
          version: null,
          searchedPaths: ['サーバーに接続できません'],
        }),
      )
      .finally(() => setReady(true));
  }, []);

  // セッション破棄 (ベストエフォート) — タブを閉じたらサーバーの一時ファイルを解放
  useEffect(() => {
    const onUnload = (): void => {
      const sid = usePcapStore.getState().sessionId;
      if (sid) releaseSession(sid);
    };
    window.addEventListener('beforeunload', onUnload);
    return () => {
      window.removeEventListener('beforeunload', onUnload);
      subRef.current?.close();
    };
  }, []);

  const handleFile = useCallback(async (file: File) => {
    const store = usePcapStore.getState();
    if (store.loading) return;
    // 前のセッション / 購読を片付ける
    subRef.current?.close();
    subRef.current = null;
    if (store.sessionId) deleteSession(store.sessionId);

    store.startLoading(file.name);
    try {
      const up = await uploadPcap(file, (loaded, total) => {
        usePcapStore.getState().setUploadProgress(total > 0 ? loaded / total : null);
      });
      usePcapStore.getState().beginUpload(up.sessionId, up.fileName);
      subRef.current = subscribeParse(up.sessionId, {
        onProgress: (parsed) => usePcapStore.getState().setParsedCount(parsed),
        onSummary: (s) => usePcapStore.getState().setSummary(s),
        onError: (message) => usePcapStore.getState().setError(message),
      });
    } catch (err) {
      usePcapStore.getState().setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const onPickFile = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      e.target.value = '';
      if (file) void handleFile(file);
    },
    [handleFile],
  );

  const openPicker = useCallback(() => {
    if (!usePcapStore.getState().loading) fileInputRef.current?.click();
  }, []);

  function flashToast(msg: string): void {
    setToast(msg);
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3500);
  }

  const copyFilter = useCallback(async () => {
    const s = usePcapStore.getState();
    if (!s.summary) {
      flashToast('PCAP を開いてから実行してください');
      return;
    }
    const filter = buildDisplayFilter(
      toFilterClickState(s.summary, {
        selectedConnId: s.selectedConnId,
        selectedIp: s.selectedIp,
        selectedProtocol: s.selectedProtocol,
        timeRange: s.timeRange,
      }),
    );
    if (filter.length === 0) {
      flashToast('絞り込み条件が空です');
      return;
    }
    try {
      await navigator.clipboard.writeText(filter);
      flashToast('フィルタ式をコピーしました');
    } catch {
      flashToast('クリップボードにアクセスできませんでした');
    }
  }, []);

  const saveFiltered = useCallback(async () => {
    const s = usePcapStore.getState();
    if (!s.summary || !s.sessionId) {
      flashToast('PCAP を開いてから実行してください');
      return;
    }
    const filter = buildDisplayFilter(
      toFilterClickState(s.summary, {
        selectedConnId: s.selectedConnId,
        selectedIp: s.selectedIp,
        selectedProtocol: s.selectedProtocol,
        timeRange: s.timeRange,
      }),
    );
    flashToast('絞り込み範囲を書き出し中…');
    try {
      await saveFilteredPcap(s.sessionId, filter, s.fileName ?? 'capture');
      flashToast('ダウンロードを開始しました');
    } catch (err) {
      flashToast(`保存失敗: ${err instanceof Error ? err.message : String(err)}`);
    }
  }, []);

  // キーボードショートカット (メニューの代替)
  useEffect(() => {
    const onKey = (e: KeyboardEvent): void => {
      const mod = e.ctrlKey || e.metaKey;
      if (!mod) return;
      // テキスト入力中（検索ボックス等）はショートカットを横取りしない
      const t = e.target as HTMLElement | null;
      if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
      const key = e.key.toLowerCase();
      if (!e.shiftKey && key === 'o') {
        e.preventDefault();
        openPicker();
      } else if (e.shiftKey && key === 'f') {
        e.preventDefault();
        void copyFilter();
      } else if (e.shiftKey && key === 's') {
        e.preventDefault();
        void saveFiltered();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [openPicker, copyFilter, saveFiltered]);

  // ドラッグ&ドロップ（深さカウンタで子要素跨ぎのちらつき/張り付きを防ぐ）
  const onDragEnter = useCallback((e: React.DragEvent) => {
    if (!e.dataTransfer.types.includes('Files')) return;
    e.preventDefault();
    dragDepth.current += 1;
    setDragging(true);
  }, []);
  const onDragOver = useCallback((e: React.DragEvent) => {
    if (e.dataTransfer.types.includes('Files')) e.preventDefault();
  }, []);
  const onDragLeave = useCallback((e: React.DragEvent) => {
    if (!e.dataTransfer.types.includes('Files')) return;
    dragDepth.current = Math.max(0, dragDepth.current - 1);
    if (dragDepth.current === 0) setDragging(false);
  }, []);
  const onDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      dragDepth.current = 0;
      setDragging(false);
      const file = e.dataTransfer.files?.[0];
      if (file) void handleFile(file);
    },
    [handleFile],
  );

  if (!ready) {
    return (
      <div className="app">
        <div className="app__body">
          <div className="empty">
            <span className="empty__hint">起動中…</span>
          </div>
        </div>
      </div>
    );
  }

  if (tshark && !tshark.found) {
    return (
      <div className="app">
        <div className="app__body">
          <ServerNotReady status={tshark} />
        </div>
        <StatusBar tshark={tshark} fileName={null} loading={false} progressLabel={null} summaryStat={null} />
      </div>
    );
  }

  const errorCount = summary?.errors.length ?? 0;
  const progressLabel = loading
    ? uploadProgress !== null
      ? `アップロード中 ${Math.round(uploadProgress * 100)}%`
      : `解析中… ${parsedCount.toLocaleString()} packets`
    : null;

  return (
    <div
      className="app"
      onDragEnter={onDragEnter}
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
    >
      <input
        ref={fileInputRef}
        type="file"
        accept=".pcap,.pcapng,.cap"
        style={{ display: 'none' }}
        onChange={onPickFile}
      />
      <div className="toolbar">
        <button type="button" className="btn btn--primary" onClick={openPicker} disabled={loading}>
          PCAP を開く
        </button>
        {summary && (
          <>
            <button type="button" className="btn" onClick={() => void copyFilter()}>
              フィルタ式コピー
            </button>
            <button type="button" className="btn" onClick={() => void saveFiltered()}>
              範囲を保存
            </button>
          </>
        )}
        <span className="toolbar__spacer" />
        {fileName && (
          <span className="toolbar__file" title={fileName}>
            {fileName}
          </span>
        )}
      </div>

      {summary && <TabBar active={view} onChange={(v) => setView(v)} errorCount={errorCount} />}
      {summary && <FilterBar summary={summary} />}

      <div className="app__body">
        {loading && !summary && (
          <div className="empty">
            <span className="empty__hint">{progressLabel}</span>
          </div>
        )}
        {!loading && !summary && !errorMessage && <DropZone onClick={openPicker} dragging={dragging} />}
        {errorMessage && !summary && (
          <div className="result">
            <div className="result__error">
              <div className="result__error-title">解析失敗</div>
              <div className="result__error-message">{errorMessage}</div>
              {fileName && <div className="result__path">{fileName}</div>}
            </div>
          </div>
        )}
        {summary && view === 'endpoints' && <EndpointsView summary={summary} />}
        {summary && view === 'timeline' && <TimelineView summary={summary} />}
        {summary && view === 'throughput' && <ThroughputView summary={summary} />}
        {summary && view === 'packets' && <PacketsView summary={summary} />}
        {summary && view === 'errors' && <ErrorsView summary={summary} />}
      </div>

      <StatusBar
        tshark={tshark}
        fileName={fileName}
        loading={loading}
        progressLabel={progressLabel}
        summaryStat={summary ? { packets: summary.packetCount, parseSec: summary.parseSec } : null}
      />
      {dragging && <div className="dropoverlay">ここに pcap をドロップ</div>}
      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}

function DropZone({ onClick, dragging }: { onClick: () => void; dragging: boolean }): JSX.Element {
  return (
    <div
      className={`dropzone${dragging ? ' dropzone--active' : ''}`}
      onClick={onClick}
      role="button"
      tabIndex={0}
    >
      <div className="dropzone__inner">
        <div className="dropzone__title">PCAP ファイルをドロップ</div>
        <div className="dropzone__sub">またはクリックして選択</div>
        <div className="empty__hint" style={{ marginTop: 14 }}>
          <span className="empty__shortcut">Ctrl</span>
          <span className="empty__shortcut">O</span>
          <span style={{ marginLeft: 6 }}>でも開けます</span>
        </div>
      </div>
    </div>
  );
}

interface StatusBarProps {
  tshark: TsharkStatus | null;
  fileName: string | null;
  loading: boolean;
  progressLabel: string | null;
  summaryStat: { packets: number; parseSec: number } | null;
}

function StatusBar({
  tshark,
  fileName,
  loading,
  progressLabel,
  summaryStat,
}: StatusBarProps): JSX.Element {
  return (
    <div className="statusbar">
      <div className="statusbar__item">
        <span
          className={`statusbar__dot ${tshark?.found ? 'statusbar__dot--ok' : 'statusbar__dot--err'}`}
        />
        <span className="statusbar__value">
          {tshark?.version ?? (tshark?.found ? 'tshark' : 'tshark not found')}
        </span>
      </div>
      <div className="statusbar__item statusbar__item--grow">
        {loading ? (
          <span>{progressLabel}</span>
        ) : fileName ? (
          <span className="statusbar__value">{fileName}</span>
        ) : null}
      </div>
      {summaryStat && (
        <>
          <div className="statusbar__item">
            <span className="statusbar__label">packets</span>
            <span className="statusbar__value">{summaryStat.packets.toLocaleString()}</span>
          </div>
          <div className="statusbar__item">
            <span className="statusbar__label">parsed in</span>
            <span className="statusbar__value">{summaryStat.parseSec.toFixed(2)}s</span>
          </div>
        </>
      )}
    </div>
  );
}
