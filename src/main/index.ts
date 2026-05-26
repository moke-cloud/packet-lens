import { app, BrowserWindow, Menu, session } from 'electron';
import { join } from 'node:path';
import { URL } from 'node:url';
import { registerIpcHandlers } from './ipc';
import { buildAppMenu } from './menu';

const isDev = !app.isPackaged;

let mainWindow: BrowserWindow | null = null;

function isAllowedNavigationUrl(target: string): boolean {
  // dev では Vite dev server (http://localhost:*) のみ許可、prod は file:// のみ許可
  try {
    const u = new URL(target);
    if (isDev) return u.protocol === 'http:' && u.hostname === 'localhost';
    return u.protocol === 'file:';
  } catch {
    return false;
  }
}

function hardenWindow(win: BrowserWindow): void {
  // 新規ウィンドウは一律拒否（OS デフォルトブラウザにも勝手には流さない）
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));

  // 想定外の URL ナビゲーションをブロック
  win.webContents.on('will-navigate', (event, target) => {
    if (!isAllowedNavigationUrl(target)) {
      event.preventDefault();
    }
  });

  // 想定外の webContents の attach も拒否
  win.webContents.on('did-attach-webview', (event) => event.preventDefault());

  // dangerous な permission は一律拒否
  win.webContents.session.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
}

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 800,
    minWidth: 1024,
    minHeight: 640,
    backgroundColor: '#1e1e1e',
    show: false,
    webPreferences: {
      preload: join(__dirname, '../preload/index.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
    },
  });

  hardenWindow(mainWindow);

  mainWindow.once('ready-to-show', () => {
    mainWindow?.show();
    if (isDev) mainWindow?.webContents.openDevTools({ mode: 'detach' });
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });

  if (isDev && process.env.ELECTRON_RENDERER_URL) {
    void mainWindow.loadURL(process.env.ELECTRON_RENDERER_URL);
  } else {
    void mainWindow.loadFile(join(__dirname, '../renderer/index.html'));
  }
}

app.whenReady().then(() => {
  // dev は Vite HMR のため eval/inline 許可。prod は厳格 CSP
  const cspProd =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'";
  const cspDev =
    "default-src 'self' http://localhost:5173 ws://localhost:5173; script-src 'self' 'unsafe-inline' 'unsafe-eval' http://localhost:5173; style-src 'self' 'unsafe-inline' http://localhost:5173; img-src 'self' data: http://localhost:5173; font-src 'self' data: http://localhost:5173; connect-src 'self' ws://localhost:5173 http://localhost:5173";
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        'Content-Security-Policy': [isDev ? cspDev : cspProd],
      },
    });
  });

  // shell.openExternal を Electron が許可する URL を本当に必要なものだけに絞る
  app.on('web-contents-created', (_e, contents) => {
    contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  });

  registerIpcHandlers();
  Menu.setApplicationMenu(buildAppMenu(() => mainWindow, { isDev }));
  createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
