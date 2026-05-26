import { contextBridge, ipcRenderer } from 'electron';
import { IpcChannel } from '@shared/types';
import type { OpenPcapResult, RendererApi, TsharkStatus } from '@shared/types';

const api: RendererApi = {
  checkTshark: () => ipcRenderer.invoke(IpcChannel.CheckTshark) as Promise<TsharkStatus>,
  setTsharkPath: (path: string) =>
    ipcRenderer.invoke(IpcChannel.SetTsharkPath, path) as Promise<TsharkStatus>,
  openPcap: () => ipcRenderer.invoke(IpcChannel.OpenPcap) as Promise<OpenPcapResult>,
  openExternal: (url: string) =>
    ipcRenderer.invoke(IpcChannel.OpenExternal, url) as Promise<boolean>,
  onMenuOpenPcap: (handler: () => void) => {
    const listener = (): void => handler();
    ipcRenderer.on(IpcChannel.MenuOpenPcap, listener);
    return () => ipcRenderer.removeListener(IpcChannel.MenuOpenPcap, listener);
  },
};

contextBridge.exposeInMainWorld('api', api);

declare global {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  interface Window {
    api: RendererApi;
  }
}
