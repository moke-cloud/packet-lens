import { ipcMain, dialog, shell, BrowserWindow, clipboard } from 'electron';
import { existsSync, statSync } from 'node:fs';
import { basename } from 'node:path';
import { IpcChannel } from '@shared/types';
import type {
  OpenPcapResult,
  PacketDetail,
  PacketDetailRequest,
  FollowStreamRequest,
  SaveFilteredArgs,
  SaveFilteredResult,
  TcpStreamData,
  TsharkStatus,
} from '@shared/types';
import { locateTshark, writeUserOverride } from './tshark/locate';
import { runTshark } from './tshark/runner';
import { Aggregator } from './pcap/aggregator';
import { clearDetailCache, fetchPacketDetail } from './tshark/detail';
import { followTcpStream } from './tshark/stream';
import { saveFiltered } from './pcap/save-filtered';

const MAX_PATH_LEN = 512;
const ALLOWED_TSHARK_NAMES = new Set(['tshark', 'tshark.exe']);
const ALLOWED_EXTERNAL_PREFIXES = ['https://www.wireshark.org/'];
const MAX_CLIPBOARD_LEN = 16 * 1024;

let cachedStatus: TsharkStatus | null = null;
/** 現在開いている pcap の絶対パス。detail / save-filtered のガードに使う */
let currentPcapPath: string | null = null;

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
      return { ok: false, filePath: null, summary: null, error: 'No window context' };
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
      return { ok: false, filePath: null, summary: null, error: null };
    }

    const pcapPath = result.filePaths[0]!;
    const status = await getTsharkStatus();
    if (!status.found || !status.path) {
      return {
        ok: false,
        filePath: pcapPath,
        summary: null,
        error: 'tshark が見つかりません。Wireshark をインストールしてください。',
      };
    }

    try {
      const fileSize = (() => {
        try {
          return statSync(pcapPath).size;
        } catch {
          return 0;
        }
      })();

      const startedAt = Date.now();
      const agg = new Aggregator();
      const handle = runTshark({ binaryPath: status.path, pcapPath }, (ev) => {
        agg.onPacket(ev.packet._source.layers);
      });
      await handle.done;
      const parseSec = (Date.now() - startedAt) / 1000;
      const summary = agg.finalize(pcapPath, fileSize, parseSec);

      // 新しい pcap を開いたので detail キャッシュは破棄
      clearDetailCache();
      currentPcapPath = pcapPath;

      return { ok: true, filePath: pcapPath, summary, error: null };
    } catch (err) {
      return {
        ok: false,
        filePath: pcapPath,
        summary: null,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  });

  ipcMain.handle(
    IpcChannel.GetPacketDetail,
    async (_evt, rawReq: unknown): Promise<PacketDetail | null> => {
      const req = sanitizeDetailRequest(rawReq);
      if (!req) return null;
      if (req.filePath !== currentPcapPath) return null;

      const status = await getTsharkStatus();
      if (!status.found || !status.path) return null;

      try {
        return await fetchPacketDetail({
          binaryPath: status.path,
          filePath: req.filePath,
          frameNumber: req.frameNumber,
        });
      } catch {
        return null;
      }
    },
  );

  ipcMain.handle(
    IpcChannel.FollowTcpStream,
    async (_evt, rawReq: unknown): Promise<TcpStreamData | null> => {
      const req = sanitizeStreamRequest(rawReq);
      if (!req) return null;
      if (req.filePath !== currentPcapPath) return null;

      const status = await getTsharkStatus();
      if (!status.found || !status.path) return null;

      try {
        return await followTcpStream({
          binaryPath: status.path,
          filePath: req.filePath,
          streamIndex: req.streamIndex,
        });
      } catch {
        return null;
      }
    },
  );

  ipcMain.handle(
    IpcChannel.SaveFilteredPcap,
    async (evt, rawArgs: unknown): Promise<SaveFilteredResult> => {
      const args = sanitizeSaveArgs(rawArgs);
      if (!args) return { ok: false, outputPath: null, error: 'invalid args' };
      if (args.filePath !== currentPcapPath) {
        return { ok: false, outputPath: null, error: 'pcap context mismatch' };
      }

      const win = BrowserWindow.fromWebContents(evt.sender);
      if (!win) return { ok: false, outputPath: null, error: 'no window' };

      const save = await dialog.showSaveDialog(win, {
        title: '抜き出した PCAP の保存先',
        defaultPath: defaultFilteredName(args.filePath),
        filters: [{ name: 'Packet Capture', extensions: ['pcapng'] }],
      });
      if (save.canceled || !save.filePath) {
        return { ok: false, outputPath: null, error: null };
      }

      const status = await getTsharkStatus();
      if (!status.found || !status.path) {
        return { ok: false, outputPath: null, error: 'tshark not found' };
      }

      try {
        await saveFiltered({
          binaryPath: status.path,
          inputPath: args.filePath,
          outputPath: save.filePath,
          displayFilter: args.displayFilter,
        });
        return { ok: true, outputPath: save.filePath, error: null };
      } catch (err) {
        return {
          ok: false,
          outputPath: null,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    },
  );

  ipcMain.handle(
    IpcChannel.WriteClipboard,
    async (_evt, rawText: unknown): Promise<boolean> => {
      if (typeof rawText !== 'string') return false;
      if (rawText.length > MAX_CLIPBOARD_LEN) return false;
      clipboard.writeText(rawText);
      return true;
    },
  );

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

function sanitizeDetailRequest(raw: unknown): PacketDetailRequest | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.filePath !== 'string' || r.filePath.length === 0) return null;
  if (typeof r.frameNumber !== 'number' || !Number.isInteger(r.frameNumber)) return null;
  if (r.frameNumber < 1 || r.frameNumber > 10_000_000) return null;
  return { filePath: r.filePath, frameNumber: r.frameNumber };
}

function sanitizeStreamRequest(raw: unknown): FollowStreamRequest | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.filePath !== 'string' || r.filePath.length === 0) return null;
  if (typeof r.streamIndex !== 'number' || !Number.isInteger(r.streamIndex)) return null;
  if (r.streamIndex < 0 || r.streamIndex > 1_000_000) return null;
  return { filePath: r.filePath, streamIndex: r.streamIndex };
}

function sanitizeSaveArgs(raw: unknown): SaveFilteredArgs | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.filePath !== 'string' || r.filePath.length === 0) return null;
  if (typeof r.displayFilter !== 'string') return null;
  if (r.displayFilter.length > 4096) return null;
  return { filePath: r.filePath, displayFilter: r.displayFilter };
}

function defaultFilteredName(inputPath: string): string {
  const base = basename(inputPath).replace(/\.(pcap|pcapng|cap)$/i, '');
  return `${base}-filtered.pcapng`;
}
