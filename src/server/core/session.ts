// セッション管理。アップロードされた pcap をセッション単位の隔離ディレクトリに保持し、
// 解析の進捗イベントを配信し、TTL / 上限超過で一時ファイルを確実に削除する。
//
// セキュリティ上の要点:
//  - セッション ID は推測不能な UUID v4。全ファイルアクセスは ID 経由でのみ解決し、
//    クライアントからパスを受け取らない（パストラバーサル不可）。
//  - ファイルは capture.<ext> 固定名で保存し、ユーザー提供のファイル名はパスに使わない。
import { randomUUID } from 'node:crypto';
import { promises as fsp } from 'node:fs';
import { join } from 'node:path';
import type { AnalysisSummary } from '../../shared/types';
import type { ServerConfig } from './config';
import type { PcapKind } from './validate';

export type ParseStatus = 'parsing' | 'ready' | 'error';

export type ParseEvent =
  | { type: 'progress'; parsed: number }
  | { type: 'done'; summary: AnalysisSummary }
  | { type: 'error'; message: string };

export interface Session {
  readonly id: string;
  readonly dir: string;
  readonly pcapPath: string;
  /** 表示用の元ファイル名（パスには使わない） */
  readonly fileName: string;
  readonly fileSize: number;
  readonly kind: PcapKind;
  readonly createdAt: number;
  lastAccess: number;
  status: ParseStatus;
  parsedCount: number;
  summary: AnalysisSummary | null;
  error: string | null;
  /** 解析中の tshark を中断する関数（未開始 / 完了後は null）。 */
  abort: (() => void) | null;
  readonly listeners: Set<(ev: ParseEvent) => void>;
}

const STAGING = '_staging';
// 解析が永遠に 'parsing' のまま wedge した場合の強制回収しきい値（parse タイムアウト上限 30 分 + 余裕）。
const PARSING_MAX_AGE_MS = 40 * 60_000;

export class SessionStore {
  private readonly sessions = new Map<string, Session>();
  private sweeper: ReturnType<typeof setInterval> | null = null;

  constructor(
    private readonly config: ServerConfig,
    private readonly now: () => number = Date.now,
  ) {}

  /** dataDir / staging を用意し、前回プロセスの残骸を掃除する。 */
  async init(): Promise<void> {
    await fsp.mkdir(this.config.dataDir, { recursive: true });
    try {
      const entries = await fsp.readdir(this.config.dataDir, { withFileTypes: true });
      await Promise.all(
        entries
          .filter((e) => e.isDirectory())
          .map((e) =>
            fsp
              .rm(join(this.config.dataDir, e.name), { recursive: true, force: true })
              .catch(() => undefined),
          ),
      );
    } catch {
      /* dataDir 未作成時は無視 */
    }
    await fsp.mkdir(this.stagingDir(), { recursive: true });
  }

  stagingDir(): string {
    return join(this.config.dataDir, STAGING);
  }

  /**
   * staging に書き込まれたアップロードファイルをセッション化する。
   * セッション数が上限なら最も古いセッションを退避（LRU）。
   */
  async adopt(
    stagingPath: string,
    fileName: string,
    fileSize: number,
    kind: PcapKind,
  ): Promise<Session> {
    if (this.sessions.size >= this.config.maxSessions) {
      await this.evictOldest();
    }

    const id = randomUUID();
    const dir = join(this.config.dataDir, id);
    await fsp.mkdir(dir, { recursive: true });
    const ext = kind === 'pcapng' ? '.pcapng' : '.pcap';
    const pcapPath = join(dir, `capture${ext}`);
    try {
      await fsp.rename(stagingPath, pcapPath);
    } catch {
      // 別ボリューム等で rename 不可なら copy+unlink にフォールバック
      await fsp.copyFile(stagingPath, pcapPath);
      await fsp.rm(stagingPath, { force: true }).catch(() => undefined);
    }

    const t = this.now();
    const session: Session = {
      id,
      dir,
      pcapPath,
      fileName: sanitizeDisplayName(fileName),
      fileSize,
      kind,
      createdAt: t,
      lastAccess: t,
      status: 'parsing',
      parsedCount: 0,
      summary: null,
      error: null,
      abort: null,
      listeners: new Set(),
    };
    this.sessions.set(id, session);
    return session;
  }

  get(id: string): Session | undefined {
    const s = this.sessions.get(id);
    if (s) s.lastAccess = this.now();
    return s;
  }

  /** lastAccess を触らずに生存確認する（解析ジョブのキャンセル判定用）。 */
  has(id: string): boolean {
    return this.sessions.has(id);
  }

  /** 解析イベントを反映し、購読者へ配信する。 */
  emit(session: Session, ev: ParseEvent): void {
    if (ev.type === 'progress') {
      session.parsedCount = ev.parsed;
    } else if (ev.type === 'done') {
      session.status = 'ready';
      session.summary = ev.summary;
      session.parsedCount = ev.summary.packetCount;
    } else {
      session.status = 'error';
      session.error = ev.message;
    }
    session.lastAccess = this.now();
    for (const fn of session.listeners) {
      try {
        fn(ev);
      } catch {
        /* 購読側の例外は配信を止めない */
      }
    }
  }

  subscribe(session: Session, fn: (ev: ParseEvent) => void): () => void {
    session.listeners.add(fn);
    return () => session.listeners.delete(fn);
  }

  async delete(id: string): Promise<void> {
    const s = this.sessions.get(id);
    if (!s) return;
    this.sessions.delete(id);
    if (s.abort) {
      try {
        s.abort();
      } catch {
        /* 中断失敗は無視 */
      }
    }
    await fsp.rm(s.dir, { recursive: true, force: true }).catch(() => undefined);
  }

  private async evictOldest(): Promise<void> {
    let oldest: Session | null = null;
    for (const s of this.sessions.values()) {
      if (!oldest || s.lastAccess < oldest.lastAccess) oldest = s;
    }
    if (oldest) await this.delete(oldest.id);
  }

  /**
   * TTL 超過セッションを掃除。解析中のものは延命するが、
   * wedge して永遠に 'parsing' のままになるケースは作成からの経過時間で強制回収する
   * （delete() が tshark を abort し一時ファイルを削除する）。
   */
  async sweep(): Promise<void> {
    const now = this.now();
    const cutoff = now - this.config.sessionTtlMs;
    const expired: string[] = [];
    for (const s of this.sessions.values()) {
      if (s.status === 'parsing') {
        if (now - s.createdAt > PARSING_MAX_AGE_MS) expired.push(s.id);
      } else if (s.lastAccess < cutoff) {
        expired.push(s.id);
      }
    }
    for (const id of expired) await this.delete(id);
  }

  startSweeper(): void {
    if (this.sweeper) return;
    this.sweeper = setInterval(() => {
      void this.sweep();
    }, this.config.sweepIntervalMs);
    this.sweeper.unref?.();
  }

  stopSweeper(): void {
    if (this.sweeper) {
      clearInterval(this.sweeper);
      this.sweeper = null;
    }
  }

  /** 全セッションを破棄（シャットダウン時）。 */
  async destroyAll(): Promise<void> {
    this.stopSweeper();
    const ids = [...this.sessions.keys()];
    await Promise.all(ids.map((id) => this.delete(id)));
  }

  get size(): number {
    return this.sessions.size;
  }
}

/** 表示用のファイル名サニタイズ（制御文字・パス区切りを除去、長さ制限）。パスには使わない。 */
function sanitizeDisplayName(name: string): string {
  let cleaned = '';
  for (const ch of name) {
    const code = ch.charCodeAt(0);
    if (code < 0x20 || code === 0x7f) continue;
    if (ch === '/' || ch === '\\') continue;
    cleaned += ch;
  }
  cleaned = cleaned.trim();
  const base = cleaned.length > 0 ? cleaned : 'capture';
  return base.length > 200 ? base.slice(0, 200) : base;
}
