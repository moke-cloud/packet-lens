import { describe, it, expect } from 'vitest';
import { Semaphore } from './concurrency';

describe('Semaphore', () => {
  it('limits concurrency and queues excess', async () => {
    const sem = new Semaphore(2);
    const r1 = await sem.acquire();
    const r2 = await sem.acquire();

    let third = false;
    const p3 = sem.acquire().then((release) => {
      third = true;
      return release;
    });

    // 2 枠埋まっているので 3 つ目は待機
    await Promise.resolve();
    expect(third).toBe(false);
    expect(sem.pending).toBe(1);

    r1();
    const r3 = await p3;
    expect(third).toBe(true);
    r2();
    r3();
  });

  it('run() releases the slot even when the task throws', async () => {
    const sem = new Semaphore(1);
    await expect(sem.run(async () => {
      throw new Error('boom');
    })).rejects.toThrow('boom');
    // スロットが解放されていれば次の run は通る
    const ok = await sem.run(async () => 'ok');
    expect(ok).toBe('ok');
  });

  it('treats max < 1 as 1', async () => {
    const sem = new Semaphore(0);
    const release = await sem.acquire();
    expect(sem.pending).toBe(0);
    release();
  });
});
