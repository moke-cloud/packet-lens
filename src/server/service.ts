// 解析ジョブのライフサイクル。アップロード直後に呼び、セマフォでスロットを確保してから tshark 解析を走らせ、
// 進捗・完了・エラーをセッション経由で配信する。SSE 接続の有無に関わらず最後まで走り、結果はセッションに保持される。
import type { AppContext } from './context';
import type { Session } from './core/session';
import { analyze } from './analyze';

export function startParse(ctx: AppContext, session: Session): void {
  if (!ctx.tshark.found || !ctx.tshark.path) {
    ctx.sessions.emit(session, {
      type: 'error',
      message: 'サーバーに tshark が見つかりません。管理者に連絡してください。',
    });
    return;
  }
  const binaryPath = ctx.tshark.path;

  // セマフォ待ち（キュー中）でもキャンセルできるよう、スロット取得前に同期で abort を設定。
  // この時点では tshark 未起動なのでフラグを立てるだけ。実行開始後に本物の abort で上書きする。
  let cancelled = false;
  session.abort = () => {
    cancelled = true;
  };

  // 解析はバックグラウンドで走らせる（呼び出し側は待たない）。
  void ctx.semaphore
    .run(async () => {
      // キュー待ちの間に削除/キャンセルされていたら、消えた一時ファイルに対して走らせない。
      if (cancelled || !ctx.sessions.has(session.id)) return;
      const handle = analyze({
        binaryPath,
        pcapPath: session.pcapPath,
        displayName: session.fileName,
        fileSize: session.fileSize,
        timeoutMs: parseTimeoutMs(session.fileSize),
        maxPackets: 5_000_000,
        onProgress: (parsed) => ctx.sessions.emit(session, { type: 'progress', parsed }),
      });
      session.abort = handle.abort;
      const summary = await handle.promise;
      ctx.sessions.emit(session, { type: 'done', summary });
    })
    .catch((err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      // abort（セッション削除など）や、既に消えたセッションへのエラーは配信しない。
      if (message !== 'aborted' && !cancelled && ctx.sessions.has(session.id)) {
        ctx.sessions.emit(session, { type: 'error', message });
      }
    })
    .finally(() => {
      session.abort = null;
    });
}

/** ファイルサイズに応じてタイムアウトを伸縮（最低 60s、1GB あたり +5 分、上限 30 分）。 */
function parseTimeoutMs(fileSize: number): number {
  const perGb = 5 * 60_000;
  const scaled = 60_000 + Math.floor((fileSize / (1024 * 1024 * 1024)) * perGb);
  return Math.min(scaled, 30 * 60_000);
}
