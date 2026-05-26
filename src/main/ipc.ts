import { ipcMain, dialog, shell, BrowserWindow } from 'electron';
import { existsSync } from 'node:fs';
import { basename } from 'node:path';
import { IpcChannel } from '@shared/types';
import type { OpenPcapResult, TsharkStatus } from '@shared/types';
import { locateTshark, writeUserOverride } from './tshark/locate';
import { runTshark } from './tshark/runner';

const MAX_PATH_LEN = 512;
const ALLOWED_TSHARK_NAMES = new Set(['tshark', 'tshark.exe']);
const ALLOWED_EXTERNAL_PREFIXES = ['https://www.wireshark.org/'];

let cachedStatus: TsharkStatus | null = null;

async function getTsharkStatus(force = false): Promise<TsharkStatus> {
  if (!force && cachedStatus) return cachedStatus;
  cachedStatus = await locateTshark();
  return cachedStatus;
}

function rejectedStatus(reason: string): TsharkStatus {
  return {
    found: false,
    path: null,
    version: null,
    searchedPaths: [reason],
  };
}

export function registerIpcHandlers(): void {
  ipcMain.handle(IpcChannel.CheckTshark, async (): Promise<TsharkStatus> => {
    return getTsharkStatus(true);
  });

  ipcMain.handle(
    IpcChannel.SetTsharkPath,
    async (_evt, rawPath: unknown): Promise<TsharkStatus> => {
      if (typeof rawPath !== 'string') {
        return rejectedStatus('invalid input: path must be a string');
      }
      const trimmed = rawPath.trim();
      if (trimmed.length === 0 || trimmed.length > MAX_PATH_LEN) {
        return rejectedStatus('invalid input: path length out of range');
      }
      const name = basename(trimmed).toLowerCase();
      if (!ALLOWED_TSHARK_NAMES.has(name)) {
        return rejectedStatus(
          `rejected: filename must be tshark or tshark.exe (got "${name}")`,
        );
      }
      if (!existsSync(trimmed)) {
        return rejectedStatus(`not found: ${trimmed}`);
      }
      await writeUserOverride(trimmed);
      cachedStatus = null;
      return getTsharkStatus(true);
    },
  );

  ipcMain.handle(IpcChannel.OpenPcap, async (evt): Promise<OpenPcapResult> => {
    const win = BrowserWindow.fromWebContents(evt.sender);
    if (!win) {
      return {
        ok: false,
        filePath: null,
        packetCount: 0,
        durationSec: 0,
        error: 'No window context',
      };
    }

    const result = await dialog.showOpenDialog(win, {
      title: 'PCAPファイルを選択',
      properties: ['openFile'],
      filters: [
        { name: 'Packet Capture', extensions: ['pcap', 'pcapng', 'cap'] },
        { name: 'All Files', extensions: ['*'] },
      ],
    });

    if (result.canceled || result.filePaths.length === 0) {
      return {
        ok: false,
        filePath: null,
        packetCount: 0,
        durationSec: 0,
        error: null,
      };
    }

    const pcapPath = result.filePaths[0]!;
    const status = await getTsharkStatus();
    if (!status.found || !status.path) {
      return {
        ok: false,
        filePath: pcapPath,
        packetCount: 0,
        durationSec: 0,
        error: 'tshark が見つかりません。Wireshark をインストールしてください。',
      };
    }

    try {
      const handle = runTshark({ binaryPath: status.path, pcapPath }, () => {
        // Phase 1: パケット数のみカウント。詳細処理は後のフェーズで。
      });
      const { packetCount, durationSec } = await handle.done;
      return {
        ok: true,
        filePath: pcapPath,
        packetCount,
        durationSec,
        error: null,
      };
    } catch (err) {
      return {
        ok: false,
        filePath: pcapPath,
        packetCount: 0,
        durationSec: 0,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  });

  ipcMain.handle(
    IpcChannel.OpenExternal,
    async (_evt, rawUrl: unknown): Promise<boolean> => {
      if (typeof rawUrl !== 'string' || rawUrl.length > 2048) return false;
      if (!ALLOWED_EXTERNAL_PREFIXES.some((p) => rawUrl.startsWith(p))) {
        return false;
      }
      await shell.openExternal(rawUrl);
      return true;
    },
  );
}
