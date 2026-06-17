// tshark 子プロセスの確実な停止。Windows では SIGTERM が子ツリーに効かないことがあるため taskkill /T /F を使う。
import { platform } from 'node:os';
import { spawn, type ChildProcess } from 'node:child_process';

export function killProcessTree(child: ChildProcess): void {
  const pid = child.pid;
  if (pid === undefined || child.killed) return;

  if (platform() === 'win32') {
    let tk: ChildProcess | null = null;
    try {
      tk = spawn('taskkill', ['/pid', String(pid), '/T', '/F'], { windowsHide: true });
    } catch {
      tk = null;
    }
    if (tk) {
      // spawn 失敗 (taskkill が PATH に無い / EMFILE 等) は同期 throw ではなく非同期 'error' で来る。
      // ハンドラを必ず付けないと unhandled 'error' でサーバープロセスごと落ちる。
      tk.on('error', () => {
        try {
          child.kill('SIGKILL');
        } catch {
          /* already dead */
        }
      });
      tk.unref?.();
      return;
    }
  }

  try {
    child.kill('SIGKILL');
  } catch {
    /* already dead */
  }
}
