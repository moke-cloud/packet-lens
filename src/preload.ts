import { contextBridge, ipcRenderer } from 'electron';
import { IpcChannel } from '@shared/types';
import type {
  FollowStreamRequest,
  OpenPcapResult,
  PacketDetail,
  PacketDetailRequest,
  RendererApi,
  SaveFilteredArgs,
  SaveFilteredResult,
  TcpStreamData,
  TsharkStatus,
} from '@shared/types';

function makeMenuListener(channel: string) {
  return (handler: () => void): (() => void) => {
    const listener = (): void => handler();
    ipcRenderer.on(channel, listener);
    return () => ipcRenderer.removeListener(channel, listener);
  };
}

const api: RendererApi = {
  checkTshark: () => ipcRenderer.invoke(IpcChannel.CheckTshark) as Promise<TsharkStatus>,
  setTsharkPath: (path: string) =>
    ipcRenderer.invoke(IpcChannel.SetTsharkPath, path) as Promise<TsharkStatus>,
  openPcap: () => ipcRenderer.invoke(IpcChannel.OpenPcap) as Promise<OpenPcapResult>,
  getPacketDetail: (req: PacketDetailRequest) =>
    ipcRenderer.invoke(IpcChannel.GetPacketDetail, req) as Promise<PacketDetail | null>,
  followTcpStream: (req: FollowStreamRequest) =>
    ipcRenderer.invoke(IpcChannel.FollowTcpStream, req) as Promise<TcpStreamData | null>,
  saveFilteredPcap: (args: SaveFilteredArgs) =>
    ipcRenderer.invoke(IpcChannel.SaveFilteredPcap, args) as Promise<SaveFilteredResult>,
  writeClipboard: (text: string) =>
    ipcRenderer.invoke(IpcChannel.WriteClipboard, text) as Promise<boolean>,
  openExternal: (url: string) =>
    ipcRenderer.invoke(IpcChannel.OpenExternal, url) as Promise<boolean>,
  onMenuOpenPcap: makeMenuListener(IpcChannel.MenuOpenPcap),
  onMenuCopyDisplayFilter: makeMenuListener(IpcChannel.MenuCopyDisplayFilter),
  onMenuSaveFiltered: makeMenuListener(IpcChannel.MenuSaveFiltered),
};

contextBridge.exposeInMainWorld('api', api);

declare global {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  interface Window {
    api: RendererApi;
  }
}
