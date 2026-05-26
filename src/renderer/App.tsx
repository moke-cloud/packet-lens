import { useCallback, useEffect, useState } from 'react';
import type { OpenPcapResult, TsharkStatus } from '@shared/types';
import { TsharkMissingDialog } from './components/TsharkMissingDialog';

export function App(): JSX.Element {
  const [tshark, setTshark] = useState<TsharkStatus | null>(null);
  const [opening, setOpening] = useState(false);
  const [result, setResult] = useState<OpenPcapResult | null>(null);

  useEffect(() => {
    void window.api.checkTshark().then(setTshark);
  }, []);

  const openPcap = useCallback(async () => {
    if (opening) return;
    setOpening(true);
    try {
      const r = await window.api.openPcap();
      // ファイル選択をキャンセルした場合は既存表示を維持
      if (r.filePath !== null || r.error !== null) {
        setResult(r);
      }
    } finally {
      setOpening(false);
    }
  }, [opening]);

  useEffect(() => {
    return window.api.onMenuOpenPcap(() => {
      void openPcap();
    });
  }, [openPcap]);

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
        <StatusBar tshark={tshark} result={result} opening={opening} />
      </div>
    );
  }

  return (
    <div className="app">
      <div className="app__body">
        {result ? <ResultPanel result={result} /> : <EmptyState />}
      </div>
      <StatusBar tshark={tshark} result={result} opening={opening} />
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

function ResultPanel({ result }: { result: OpenPcapResult }): JSX.Element {
  if (!result.ok) {
    return (
      <div className="result">
        <div className="result__error">
          <div className="result__error-title">解析失敗</div>
          <div className="result__error-message">
            {result.error ?? '不明なエラー'}
          </div>
          {result.filePath && (
            <div
              className="result__path"
              style={{ marginTop: 8, marginBottom: 0 }}
            >
              {result.filePath}
            </div>
          )}
        </div>
      </div>
    );
  }
  return (
    <div className="result">
      {result.filePath && <div className="result__path">{result.filePath}</div>}
      <div className="result__grid">
        <div className="result__cell">
          <div className="result__cell-label">Packets</div>
          <div className="result__cell-value">
            {result.packetCount.toLocaleString()}
          </div>
        </div>
        <div className="result__cell">
          <div className="result__cell-label">Parse time</div>
          <div className="result__cell-value">
            {result.durationSec.toFixed(2)}s
          </div>
        </div>
      </div>
    </div>
  );
}

interface StatusBarProps {
  tshark: TsharkStatus;
  result: OpenPcapResult | null;
  opening: boolean;
}

function StatusBar({ tshark, result, opening }: StatusBarProps): JSX.Element {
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
        ) : result?.ok && result.filePath ? (
          <span className="statusbar__value">{result.filePath}</span>
        ) : null}
      </div>
      {result?.ok && (
        <>
          <div className="statusbar__item">
            <span className="statusbar__label">packets</span>
            <span className="statusbar__value">
              {result.packetCount.toLocaleString()}
            </span>
          </div>
          <div className="statusbar__item">
            <span className="statusbar__label">parsed in</span>
            <span className="statusbar__value">
              {result.durationSec.toFixed(2)}s
            </span>
          </div>
        </>
      )}
    </div>
  );
}
