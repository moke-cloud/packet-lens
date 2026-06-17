import type { TsharkStatus } from '@shared/types';

interface Props {
  status: TsharkStatus;
}

const WIRESHARK_DL_URL = 'https://www.wireshark.org/download.html';

/**
 * サーバー側に tshark が無い / 接続できないときの案内。
 * 解析エンジンはサーバーの tshark なので、対処は基本的にサーバー管理者の作業になる。
 */
export function ServerNotReady({ status }: Props): JSX.Element {
  return (
    <div className="missing">
      <div className="missing__card">
        <h1 className="missing__title">解析エンジンに接続できません</h1>
        <p className="missing__lead">
          PacketLens はサーバー上の tshark を解析エンジンに使います。サーバーで tshark
          が見つからないか、サーバーへ接続できませんでした。
        </p>

        <div className="missing__section">
          <div className="missing__section-title">サーバー管理者の方へ</div>
          <ul>
            <li>サーバーに Wireshark / tshark がインストールされているか確認してください。</li>
            <li>
              標準パス以外にある場合は環境変数 <code>PACKETLENS_TSHARK_PATH</code>{' '}
              で tshark の絶対パスを指定してください。
            </li>
            <li>サーバープロセスを再起動すると再検出します。</li>
          </ul>
          <a
            className="missing__link"
            href={WIRESHARK_DL_URL}
            target="_blank"
            rel="noreferrer noopener"
          >
            {WIRESHARK_DL_URL}
          </a>
        </div>

        <details>
          <summary>サーバーが検索したパス</summary>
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
