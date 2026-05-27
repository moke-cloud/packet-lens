import { app, BrowserWindow, Menu, shell } from 'electron';
import type { MenuItemConstructorOptions } from 'electron';
import { IpcChannel } from '@shared/types';

interface BuildAppMenuOptions {
  isDev: boolean;
}

export function buildAppMenu(
  getWindow: () => BrowserWindow | null,
  opts: BuildAppMenuOptions,
): Menu {
  const isMac = process.platform === 'darwin';

  const sendToRenderer = (channel: string): void => {
    const win = getWindow();
    if (win) win.webContents.send(channel);
  };

  const fileMenu: MenuItemConstructorOptions = {
    label: 'ファイル',
    submenu: [
      {
        label: 'PCAP を開く...',
        accelerator: 'CmdOrCtrl+O',
        click: () => sendToRenderer(IpcChannel.MenuOpenPcap),
      },
      { type: 'separator' },
      {
        label: 'フィルタ式をコピー',
        accelerator: 'CmdOrCtrl+Shift+F',
        click: () => sendToRenderer(IpcChannel.MenuCopyDisplayFilter),
      },
      {
        label: '選択範囲を pcap で保存...',
        accelerator: 'CmdOrCtrl+Shift+S',
        click: () => sendToRenderer(IpcChannel.MenuSaveFiltered),
      },
      { type: 'separator' },
      isMac ? { role: 'close' } : { role: 'quit', label: '終了' },
    ],
  };

  const devOnlyView: MenuItemConstructorOptions[] = opts.isDev
    ? [
        { role: 'reload', label: '再読み込み' },
        { role: 'forceReload', label: '強制再読み込み' },
        { role: 'toggleDevTools', label: 'DevTools を切り替え' },
        { type: 'separator' },
      ]
    : [];

  const viewMenu: MenuItemConstructorOptions = {
    label: '表示',
    submenu: [
      ...devOnlyView,
      { role: 'resetZoom', label: 'ズームをリセット' },
      { role: 'zoomIn', label: 'ズームイン' },
      { role: 'zoomOut', label: 'ズームアウト' },
      { type: 'separator' },
      { role: 'togglefullscreen', label: 'フルスクリーン' },
    ],
  };

  const helpMenu: MenuItemConstructorOptions = {
    label: 'ヘルプ',
    submenu: [
      {
        label: 'Wireshark をダウンロード',
        click: () => {
          void shell.openExternal('https://www.wireshark.org/download.html');
        },
      },
      {
        label: `PacketLens について (v${app.getVersion()})`,
        click: () => {
          const win = getWindow();
          if (!win) return;
          void shell.openExternal('https://github.com/moke-cloud/packet-lens');
        },
      },
    ],
  };

  const template: MenuItemConstructorOptions[] = [];

  if (isMac) {
    template.push({
      label: app.name,
      submenu: [
        { role: 'about' },
        { type: 'separator' },
        { role: 'services' },
        { type: 'separator' },
        { role: 'hide' },
        { role: 'hideOthers' },
        { role: 'unhide' },
        { type: 'separator' },
        { role: 'quit' },
      ],
    });
  }

  template.push(fileMenu, viewMenu, helpMenu);

  return Menu.buildFromTemplate(template);
}
