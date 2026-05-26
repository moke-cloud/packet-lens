import { useState } from 'react';
import type { TsharkStatus } from '@shared/types';

interface Props {
  status: TsharkStatus;
  onSetPath: (path: string) => Promise<TsharkStatus>;
}

const WIRESHARK_DL_URL = 'https://www.wireshark.org/download.html';

export function TsharkMissingDialog({ status, onSetPath }: Props): JSX.Element {
  const [manualPath, setManualPath] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    if (!manualPath.trim()) return;
    setSubmitting(true);
    setErrorMessage(null);
    try {
      const result = await onSetPath(manualPath.trim());
      if (!result.found) {
        const reason = result.searchedPaths[0] ?? '不明な理由';
        setErrorMessage(`パスを保存できませんでした: ${reason}`);
      }
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  }

  function openWiresharkSite(): void {
    void window.api.openExternal(WIRESHARK_DL_URL);
  }

  return (
    <div className="missing">
      <div className="missing__card">
        <h1 className="missing__title">tshark not found</h1>
        <p className="missing__lead">
          PacketLens は Wireshark 付属の tshark を解析エンジンに使います。
        </p>

        <div className="missing__section">
          <div className="missing__section-title">Wireshark をインストール</div>
          <button
            type="button"
            className="missing__link missing__link--button"
            onClick={openWiresharkSite}
          >
            {WIRESHARK_DL_URL}
          </button>
        </div>

        <div className="missing__section">
          <div className="missing__section-title">または tshark のパスを指定</div>
          <form className="missing__form" onSubmit={handleSubmit}>
            <input
              type="text"
              className="input"
              value={manualPath}
              onChange={(e) => setManualPath(e.target.value)}
              placeholder="C:\Program Files\Wireshark\tshark.exe"
              spellCheck={false}
            />
            <button
              type="submit"
              className="btn btn--primary"
              disabled={submitting || !manualPath.trim()}
            >
              {submitting ? '...' : 'Save'}
            </button>
          </form>
          {errorMessage && (
            <p className="missing__error" role="alert">
              {errorMessage}
            </p>
          )}
        </div>

        <details>
          <summary>検索したパス</summary>
          <ul>
            {status.searchedPaths.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        </details>
      </div>
    </div>
  );
}
