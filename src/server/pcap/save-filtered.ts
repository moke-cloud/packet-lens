import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { resolve as resolvePath } from 'node:path';
import { checkDisplayFilter } from '../core/validate';

const execFileAsync = promisify(execFile);

const SAVE_TIMEOUT_MS = 60_000;
const MAX_BUFFER = 4 * 1024 * 1024;

export interface SaveFilteredOptions {
  binaryPath: string;
  inputPath: string;
  outputPath: string;
  displayFilter: string;
}

export async function saveFiltered(opts: SaveFilteredOptions): Promise<void> {
  // 呼び出し元に依らず安全になるよう、フィルタ検証を一元化（文字種 + 先頭ハイフン拒否 + 長さ）。
  const check = checkDisplayFilter(opts.displayFilter);
  if (!check.ok) {
    throw new Error(check.reason ?? 'invalid filter');
  }

  const inPath = resolvePath(opts.inputPath);
  const outPath = resolvePath(opts.outputPath);
  if (inPath === outPath) {
    throw new Error('output must differ from input');
  }

  const args = ['-r', inPath, '-w', outPath, '-n'];
  if (opts.displayFilter.trim().length > 0) {
    args.push('-Y', opts.displayFilter);
  }

  await execFileAsync(opts.binaryPath, args, {
    timeout: SAVE_TIMEOUT_MS,
    maxBuffer: MAX_BUFFER,
    windowsHide: true,
    env: { ...process.env, WIRESHARK_DISABLE_LUA: '1' },
  });
}
