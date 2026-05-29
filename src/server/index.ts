// PacketLens サーバー起動。Fastify で /api を提供し、ビルド済み React SPA を静的配信する。
import Fastify from 'fastify';
import multipart from '@fastify/multipart';
import fastifyStatic from '@fastify/static';
import { fileURLToPath } from 'node:url';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { createContext } from './context';
import { registerRoutes } from './routes';

async function main(): Promise<void> {
  const ctx = await createContext();

  const app = Fastify({
    logger: { level: process.env.PACKETLENS_LOG_LEVEL ?? 'info' },
    // JSON ボディは save-filtered のフィルタ文字列のみなので小さく。アップロードは multipart 側の上限で制御。
    bodyLimit: 1 * 1024 * 1024,
  });

  await app.register(multipart, {
    limits: {
      fileSize: ctx.config.maxUploadBytes,
      files: 1,
      parts: 16,
    },
    // 超過時に例外を投げず truncated フラグで扱う（ルート側で 413 を返す）
    throwFileSizeLimit: false,
  });

  registerRoutes(app, ctx);

  // ビルド済みクライアントを静的配信（dist/server から見た ../client）
  const clientDir = fileURLToPath(new URL('../client', import.meta.url));
  if (existsSync(join(clientDir, 'index.html'))) {
    await app.register(fastifyStatic, { root: clientDir, wildcard: false });
    // SPA フォールバック: /api 以外の GET は index.html を返す
    app.setNotFoundHandler((req, reply) => {
      if (req.method === 'GET' && !req.url.startsWith('/api')) {
        return reply.sendFile('index.html');
      }
      return reply.code(404).send({ error: 'not found' });
    });
  } else {
    app.log.warn(`client build not found at ${clientDir} (dev では vite を使用)`);
  }

  // グレースフルシャットダウン: 一時ファイルを掃除してから終了
  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    app.log.info(`${signal} 受信。シャットダウンします`);
    try {
      await ctx.sessions.destroyAll();
      await app.close();
    } finally {
      process.exit(0);
    }
  };
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));

  // 安全網: 想定外の例外/未処理 Promise でサーバー全体が落ちないようにログだけして継続する
  // （多人数共有サービスなので、1 リクエスト起因のエラーで全停止させない）。
  process.on('uncaughtException', (err) => {
    app.log.error({ err }, 'uncaughtException');
  });
  process.on('unhandledRejection', (reason) => {
    app.log.error({ err: reason }, 'unhandledRejection');
  });

  await app.listen({ port: ctx.config.port, host: ctx.config.host });

  if (!ctx.tshark.found) {
    app.log.warn(
      `tshark が見つかりません。検索パス: ${ctx.tshark.searchedPaths.join(' | ')}。` +
        `PACKETLENS_TSHARK_PATH で明示指定できます。`,
    );
  } else {
    app.log.info(`tshark: ${ctx.tshark.version ?? ctx.tshark.path}`);
  }
}

main().catch((err) => {
  console.error('起動に失敗しました:', err);
  process.exit(1);
});
