import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { resolve as resolvePath } from 'node:path';

const execFileAsync = promisify(execFile);

const SAVE_TIMEOUT_MS = 60_000;
const MAX_BUFFER = 4 * 1024 * 1024;
const MAX_FILTER_LEN = 4096;

export interface SaveFilteredOptions {
  binaryPath: string;
  inputPath: string;
  outputPath: string;
  displayFilter: string;
}

/** display filter は次の文字のみ許可（注入防止）。Wireshark フィルタの正常な表現には十分。 */
const FILTER_ALLOWED = /^[\w\s=!<>().|&"'\-+*/:.,?\[\]@]*$/;

export async function saveFiltered(opts: SaveFilteredOptions): Promise<void> {
  if (typeof opts.displayFilter !== 'string') {
    throw new Error('invalid filter');
  }
  if (opts.displayFilter.length > MAX_FILTER_LEN) {
    throw new Error('filter too long');
  }
  if (opts.displayFilter.length > 0 && !FILTER_ALLOWED.test(opts.displayFilter)) {
    throw new Error('filter contains disallowed characters');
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
  });
}
