// アプリ全体で共有する状態。設定・セッションストア・tshark 同時実行セマフォ・tshark 検出結果。
import type { TsharkStatus } from '../shared/types';
import { loadConfig, type ServerConfig } from './core/config';
import { SessionStore } from './core/session';
import { Semaphore } from './core/concurrency';
import { locateTshark } from './tshark/locate';

export interface AppContext {
  config: ServerConfig;
  sessions: SessionStore;
  /** tshark プロセスの同時起動数を制限する。 */
  semaphore: Semaphore;
  /** 起動時に検出した tshark。再検出は refreshTshark で。 */
  tshark: TsharkStatus;
  refreshTshark(): Promise<TsharkStatus>;
}

export async function createContext(): Promise<AppContext> {
  const config = loadConfig();
  const sessions = new SessionStore(config);
  await sessions.init();
  sessions.startSweeper();
  const semaphore = new Semaphore(config.maxConcurrentTshark);

  const ctx: AppContext = {
    config,
    sessions,
    semaphore,
    tshark: await locateTshark(config.tsharkPath),
    async refreshTshark() {
      this.tshark = await locateTshark(this.config.tsharkPath);
      return this.tshark;
    },
  };
  return ctx;
}
