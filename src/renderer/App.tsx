import { useCallback, useEffect, useState } from 'react';
import type { TsharkStatus } from '@shared/types';
import { TsharkMissingDialog } from './components/TsharkMissingDialog';
import { TabBar } from './components/TabBar';
import { FilterBar } from './components/FilterBar';
import { EndpointsView } from './views/EndpointsView';
import { TimelineView } from './views/TimelineView';
import { ThroughputView } from './views/ThroughputView';
import { PacketsView } from './views/PacketsView';
import { ErrorsView } from './views/ErrorsView';
import { usePcapStore, toFilterClickState } from './stores/pcap';
import { buildDisplayFilter } from '@shared/filter';

export function App(): JSX.Element {
  const [tshark, setTshark] = useState<TsharkStatus | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const loading = usePcapStore((s) => s.loading);
  const summary = usePcapStore((s) => s.summary);
  const errorMessage = usePcapStore((s) => s.errorMessage);
  const filePath = usePcapStore((s) => s.filePath);
  const view = usePcapStore((s) => s.view);
  const setView = usePcapStore((s) => s.setView);
  const setLoading = usePcapStore((s) => s.setLoading);
  const setSummary = usePcapStore((s) => s.setSummary);
  const setError = usePcapStore((s) => s.setError);

  useEffect(() => {
    void window.api.checkTshark().then(setTshark);
  }, []);

  const openPcap = useCallback(async () => {
    if (loading) return;
    setLoading(true);
    try {
      const r = await window.api.openPcap();
      if (r.ok && r.summary && r.filePath) {
        setSummary(r.filePath, r.summary);
      } else if (r.error) {
        setError(r.filePath, r.error);
      } else {
        // canceled
        setLoading(false);
      }
    } catch (err) {
      setError(null, err instanceof Error ? err.message : String(err));
    }
  }, [loading, setLoading, setSummary, setError]);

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
    const ok = await window.api.writeClipboard(filter);
    flashToast(ok ? 'フィルタ式をコピーしました' : 'コピーに失敗しました');
  }, []);

  const saveFiltered = useCallback(async () => {
    const s = usePcapStore.getState();
    if (!s.summary || !s.filePath) {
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
    const res = await window.api.saveFilteredPcap({
      filePath: s.filePath,
      displayFilter: filter,
    });
    if (res.ok && res.outputPath) {
      flashToast(`保存しました: ${res.outputPath}`);
    } else if (res.error) {
      flashToast(`保存失敗: ${res.error}`);
    }
  }, []);

  function flashToast(msg: string): void {
    setToast(msg);
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3500);
  }

  useEffect(() => {
    const offOpen = window.api.onMenuOpenPcap(() => {
      void openPcap();
    });
    const offCopy = window.api.onMenuCopyDisplayFilter(() => {
      void copyFilter();
    });
    const offSave = window.api.onMenuSaveFiltered(() => {
      void saveFiltered();
    });
    return () => {
      offOpen();
      offCopy();
      offSave();
    };
  }, [openPcap, copyFilter, saveFiltered]);

  async function setTsharkPath(path: string): Promise<TsharkStatus> {
    const updated = await window.api.setTsharkPath(path);
    setTshark(updated);
    return updated;
  }

  if (tshark === null) {
    return (
      <div className="app">
        <div className="app__body">
          <div className="empty">
            <span className="empty__hint">起動中</span>
          </div>
        </div>
      </div>
    );
  }

  if (!tshark.found) {
    return (
      <div className="app">
        <div className="app__body">
          <TsharkMissingDialog status={tshark} onSetPath={setTsharkPath} />
        </div>
        <StatusBar
          tshark={tshark}
          filePath={filePath}
          opening={loading}
          summaryStat={null}
        />
      </div>
    );
  }

  const errorCount = summary?.errors.length ?? 0;

  return (
    <div className="app">
      {summary && (
        <TabBar
          active={view}
          onChange={(v) => setView(v)}
          errorCount={errorCount}
        />
      )}
      {summary && <FilterBar summary={summary} />}
      <div className="app__body">
        {loading && !summary && (
          <div className="empty">
            <span className="empty__hint">解析中…</span>
          </div>
        )}
        {!loading && !summary && !errorMessage && <EmptyState />}
        {errorMessage && !summary && (
          <div className="result">
            <div className="result__error">
              <div className="result__error-title">解析失敗</div>
              <div className="result__error-message">{errorMessage}</div>
              {filePath && <div className="result__path">{filePath}</div>}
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
        filePath={filePath}
        opening={loading}
        summaryStat={summary ? { packets: summary.packetCount, parseSec: summary.parseSec } : null}
      />
      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}

function EmptyState(): JSX.Element {
  return (
    <div className="empty">
      <div className="empty__hint">
        <span className="empty__shortcut">Ctrl</span>
        <span className="empty__shortcut">O</span>
        <span style={{ marginLeft: 6 }}>で PCAP ファイルを開く</span>
      </div>
    </div>
  );
}

interface StatusBarProps {
  tshark: TsharkStatus;
  filePath: string | null;
  opening: boolean;
  summaryStat: { packets: number; parseSec: number } | null;
}

function StatusBar({
  tshark,
  filePath,
  opening,
  summaryStat,
}: StatusBarProps): JSX.Element {
  return (
    <div className="statusbar">
      <div className="statusbar__item">
        <span
          className={`statusbar__dot ${tshark.found ? 'statusbar__dot--ok' : 'statusbar__dot--err'}`}
        />
        <span className="statusbar__value">
          {tshark.version ?? (tshark.found ? 'tshark' : 'tshark not found')}
        </span>
      </div>
      <div className="statusbar__item statusbar__item--grow">
        {opening ? (
          <span>解析中…</span>
        ) : filePath ? (
          <span className="statusbar__value">{filePath}</span>
        ) : null}
      </div>
      {summaryStat && (
        <>
          <div className="statusbar__item">
            <span className="statusbar__label">packets</span>
            <span className="statusbar__value">
              {summaryStat.packets.toLocaleString()}
            </span>
          </div>
          <div className="statusbar__item">
            <span className="statusbar__label">parsed in</span>
            <span className="statusbar__value">
              {summaryStat.parseSec.toFixed(2)}s
            </span>
          </div>
        </>
      )}
    </div>
  );
}
