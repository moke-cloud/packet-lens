// tshark 子プロセスの同時起動数を制限する非同期セマフォ。
// 多人数同時利用でサーバーの CPU / メモリが枯渇するのを防ぐ。上限超過分はキューで待つ。

export class Semaphore {
  private available: number;
  private readonly waiters: Array<() => void> = [];

  constructor(max: number) {
    this.available = Math.max(1, Math.floor(max));
  }

  /** スロットを取得する。解放用の関数を返す。必ず finally で呼ぶこと。 */
  async acquire(): Promise<() => void> {
    if (this.available > 0) {
      this.available--;
      return this.makeRelease();
    }
    await new Promise<void>((resolve) => this.waiters.push(resolve));
    // resolve された時点で available は呼び出し側のために 1 消費済み (release が次に渡す)
    return this.makeRelease();
  }

  private makeRelease(): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = this.waiters.shift();
      if (next) {
        // available は減らしたまま、待機者へスロットを引き継ぐ
        next();
      } else {
        this.available++;
      }
    };
  }

  /** 現在の待機者数 (監視・ステータス表示用)。 */
  get pending(): number {
    return this.waiters.length;
  }

  /** ヘルパー: 取得→実行→確実に解放 を 1 つにまとめる。 */
  async run<T>(fn: () => Promise<T>): Promise<T> {
    const release = await this.acquire();
    try {
      return await fn();
    } finally {
      release();
    }
  }
}
