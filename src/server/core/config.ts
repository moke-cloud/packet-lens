// サーバー設定。すべて環境変数で上書き可能。社内サーバーの管理者が運用時に調整する。
import { tmpdir, cpus } from 'node:os';
import { join, resolve } from 'node:path';

export interface ServerConfig {
  /** リッスンポート */
  port: number;
  /** バインドホスト */
  host: string;
  /** セッションごとの一時 pcap を置くベースディレクトリ */
  dataDir: string;
  /** アップロード 1 ファイルあたりのハード上限 (bytes) */
  maxUploadBytes: number;
  /** 同時に走らせる tshark プロセスの最大数 (それ以上はキュー待ち) */
  maxConcurrentTshark: number;
  /** アイドルセッションの寿命 (ms)。超えたら一時ファイルを削除 */
  sessionTtlMs: number;
  /** TTL スイープ間隔 (ms) */
  sweepIntervalMs: number;
  /** 同時に保持できるセッション数の上限 */
  maxSessions: number;
  /** tshark バイナリの明示パス (管理者指定)。null なら自動検出。UI からは設定不可。 */
  tsharkPath: string | null;
}

function intEnv(name: string, def: number, min = 1): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim().length === 0) return def;
  const n = Number(raw);
  if (!Number.isFinite(n)) return def;
  const floored = Math.floor(n);
  return floored >= min ? floored : def;
}

function strEnv(name: string): string | null {
  const raw = process.env[name];
  if (raw === undefined) return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export function loadConfig(): ServerConfig {
  const defaultConcurrency = Math.max(2, cpus().length - 1);
  return {
    port: intEnv('PACKETLENS_PORT', 8080),
    host: strEnv('PACKETLENS_HOST') ?? '0.0.0.0',
    dataDir: resolve(strEnv('PACKETLENS_DATA_DIR') ?? join(tmpdir(), 'packet-lens')),
    maxUploadBytes: intEnv('PACKETLENS_MAX_UPLOAD_MB', 1024) * 1024 * 1024,
    maxConcurrentTshark: intEnv('PACKETLENS_MAX_CONCURRENT', defaultConcurrency),
    sessionTtlMs: intEnv('PACKETLENS_SESSION_TTL_MIN', 30) * 60_000,
    sweepIntervalMs: 60_000,
    maxSessions: intEnv('PACKETLENS_MAX_SESSIONS', 100),
    tsharkPath: strEnv('PACKETLENS_TSHARK_PATH'),
  };
}
