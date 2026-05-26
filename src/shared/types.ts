// Main process ↔ Renderer 共通型

export interface TsharkStatus {
  found: boolean;
  path: string | null;
  version: string | null;
  searchedPaths: string[];
}

export interface OpenPcapResult {
  ok: boolean;
  filePath: string | null;
  packetCount: number;
  durationSec: number;
  error: string | null;
}

// IPC チャンネル名（型安全のため定数化）
export const IpcChannel = {
  CheckTshark: 'tshark:check',
  SetTsharkPath: 'tshark:set-path',
  OpenPcap: 'pcap:open',
  OpenExternal: 'shell:open-external',
  MenuOpenPcap: 'menu:open-pcap',
} as const;

export type IpcChannelName = (typeof IpcChannel)[keyof typeof IpcChannel];

export interface RendererApi {
  checkTshark(): Promise<TsharkStatus>;
  setTsharkPath(path: string): Promise<TsharkStatus>;
  openPcap(): Promise<OpenPcapResult>;
  /** Open a vetted external URL in the OS default browser. Returns true on success. */
  openExternal(url: string): Promise<boolean>;
  /** Subscribe to "File > Open PCAP" menu events. Returns unsubscribe. */
  onMenuOpenPcap(handler: () => void): () => void;
}
