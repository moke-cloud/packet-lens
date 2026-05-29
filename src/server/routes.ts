// HTTP ルート定義。すべて /api 配下。SSE 以外は JSON。
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { createReadStream, createWriteStream, promises as fsp } from 'node:fs';
import { open as fsOpen } from 'node:fs/promises';
import { pipeline } from 'node:stream/promises';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import type { AppContext } from './context';
import type { HealthResponse, UploadResponse } from '../shared/types';
import {
  sniffPcapKind,
  isValidSessionId,
  parseFrameNumber,
  parseStreamIndex,
  checkDisplayFilter,
} from './core/validate';
import { startParse } from './service';
import { fetchPacketDetail } from './tshark/detail';
import { followTcpStream } from './tshark/stream';
import { saveFiltered } from './pcap/save-filtered';

/** :id を検証し、生きているセッションを返す。無ければ reply に応答してから null を返す。 */
function requireSession(ctx: AppContext, req: FastifyRequest, reply: FastifyReply) {
  const id = (req.params as { id?: string }).id;
  if (!isValidSessionId(id)) {
    void reply.code(400).send({ error: 'invalid session id' });
    return null;
  }
  const session = ctx.sessions.get(id);
  if (!session) {
    void reply.code(404).send({ error: 'session not found or expired' });
    return null;
  }
  return session;
}

export function registerRoutes(app: FastifyInstance, ctx: AppContext): void {
  /* ----------------------------- health ----------------------------- */
  app.get('/api/health', async () => {
    const res: HealthResponse = { ok: ctx.tshark.found, tshark: ctx.tshark };
    return res;
  });

  /* --------------------------- upload pcap -------------------------- */
  app.post('/api/pcap', async (req, reply) => {
    if (!ctx.tshark.found) {
      return reply.code(503).send({ error: 'サーバーに tshark が見つかりません。管理者に連絡してください。' });
    }

    let data;
    try {
      data = await req.file();
    } catch {
      return reply.code(400).send({ error: 'multipart のファイルが必要です (field: file)' });
    }
    if (!data) {
      return reply.code(400).send({ error: 'ファイルがありません' });
    }

    const stagingPath = join(ctx.sessions.stagingDir(), randomUUID());
    try {
      await pipeline(data.file, createWriteStream(stagingPath));
    } catch (err) {
      await fsp.rm(stagingPath, { force: true }).catch(() => undefined);
      req.log.error({ err }, 'upload pipeline failed');
      return reply.code(500).send({ error: 'アップロードに失敗しました' });
    }

    // サイズ上限超過（@fastify/multipart が truncated フラグを立てる）
    if (data.file.truncated) {
      await fsp.rm(stagingPath, { force: true }).catch(() => undefined);
      const mb = Math.floor(ctx.config.maxUploadBytes / (1024 * 1024));
      return reply.code(413).send({ error: `ファイルが上限 ${mb}MB を超えています` });
    }

    // マジックナンバー検証（拡張子 / MIME は信用しない）
    const head = Buffer.alloc(32);
    let bytesRead = 0;
    const fh = await fsOpen(stagingPath, 'r');
    try {
      ({ bytesRead } = await fh.read(head, 0, 32, 0));
    } finally {
      await fh.close();
    }
    const kind = sniffPcapKind(head.subarray(0, bytesRead));
    if (!kind) {
      await fsp.rm(stagingPath, { force: true }).catch(() => undefined);
      return reply.code(415).send({ error: 'pcap / pcapng 形式ではありません（マジックナンバー不一致）' });
    }

    const stat = await fsp.stat(stagingPath);
    if (stat.size === 0) {
      await fsp.rm(stagingPath, { force: true }).catch(() => undefined);
      return reply.code(400).send({ error: '空のファイルです' });
    }

    const session = await ctx.sessions.adopt(stagingPath, data.filename ?? 'capture', stat.size, kind);
    startParse(ctx, session);

    const res: UploadResponse = {
      sessionId: session.id,
      fileName: session.fileName,
      fileSize: session.fileSize,
      kind,
    };
    return reply.code(201).send(res);
  });

  /* ----------------------- SSE: parse events ------------------------ */
  app.get('/api/pcap/:id/events', (req, reply) => {
    const session = requireSession(ctx, req, reply);
    if (!session) return;

    reply.hijack();
    const res = reply.raw;
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      // リバースプロキシ (nginx 等) の SSE バッファリングを無効化
      'X-Accel-Buffering': 'no',
    });
    res.flushHeaders?.();

    let seq = 0;
    const send = (event: string, payload: unknown): void => {
      if (res.writableEnded) return;
      res.write(`id: ${++seq}\nevent: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
    };

    // 既に完了 / 失敗していれば即座に最終イベントを返して終了
    if (session.status === 'ready' && session.summary) {
      send('summary', session.summary);
      res.end();
      return;
    }
    if (session.status === 'error') {
      send('failed', { message: session.error ?? 'unknown error' });
      res.end();
      return;
    }

    // 解析中: 現在値を送り、以降を購読
    send('progress', { parsed: session.parsedCount });

    const heartbeat = setInterval(() => {
      if (!res.writableEnded) res.write(': keep-alive\n\n');
    }, 20_000);
    heartbeat.unref?.();

    const cleanup = (): void => {
      clearInterval(heartbeat);
      unsub();
    };

    const unsub = ctx.sessions.subscribe(session, (ev) => {
      if (ev.type === 'progress') {
        send('progress', { parsed: ev.parsed });
      } else if (ev.type === 'done') {
        send('summary', ev.summary);
        cleanup();
        res.end();
      } else {
        send('failed', { message: ev.message });
        cleanup();
        res.end();
      }
    });

    req.raw.on('close', cleanup);
  });

  /* ------------------- polling fallback: summary -------------------- */
  app.get('/api/pcap/:id/summary', async (req, reply) => {
    const session = requireSession(ctx, req, reply);
    if (!session) return;
    if (session.status === 'ready' && session.summary) {
      return { status: 'ready', summary: session.summary };
    }
    if (session.status === 'error') {
      return { status: 'error', error: session.error };
    }
    return { status: 'parsing', parsed: session.parsedCount };
  });

  /* ----------------------- packet detail ---------------------------- */
  app.get('/api/pcap/:id/packet/:frame', async (req, reply) => {
    const session = requireSession(ctx, req, reply);
    if (!session) return;
    const frameNumber = parseFrameNumber((req.params as { frame?: string }).frame);
    if (frameNumber === null) return reply.code(400).send({ error: 'invalid frame number' });
    if (!ctx.tshark.found || !ctx.tshark.path) {
      return reply.code(503).send({ error: 'tshark unavailable' });
    }
    const binaryPath = ctx.tshark.path;
    try {
      const detail = await ctx.semaphore.run(() =>
        fetchPacketDetail({ binaryPath, filePath: session.pcapPath, frameNumber }),
      );
      return detail;
    } catch (err) {
      req.log.error({ err }, 'packet detail failed');
      return reply.code(500).send({ error: 'パケット詳細の取得に失敗しました' });
    }
  });

  /* --------------------- follow tcp stream -------------------------- */
  app.get('/api/pcap/:id/stream/:streamIndex', async (req, reply) => {
    const session = requireSession(ctx, req, reply);
    if (!session) return;
    const streamIndex = parseStreamIndex((req.params as { streamIndex?: string }).streamIndex);
    if (streamIndex === null) return reply.code(400).send({ error: 'invalid stream index' });
    if (!ctx.tshark.found || !ctx.tshark.path) {
      return reply.code(503).send({ error: 'tshark unavailable' });
    }
    const binaryPath = ctx.tshark.path;
    try {
      const streamData = await ctx.semaphore.run(() =>
        followTcpStream({ binaryPath, filePath: session.pcapPath, streamIndex }),
      );
      return streamData;
    } catch (err) {
      req.log.error({ err }, 'follow tcp stream failed');
      return reply.code(500).send({ error: 'TCP stream の取得に失敗しました' });
    }
  });

  /* --------------------- save filtered pcapng ----------------------- */
  app.post('/api/pcap/:id/save-filtered', async (req, reply) => {
    const session = requireSession(ctx, req, reply);
    if (!session) return;
    const body = (req.body ?? {}) as { displayFilter?: unknown };
    const displayFilter = typeof body.displayFilter === 'string' ? body.displayFilter : '';
    const check = checkDisplayFilter(displayFilter);
    if (!check.ok) return reply.code(400).send({ error: check.reason });
    if (!ctx.tshark.found || !ctx.tshark.path) {
      return reply.code(503).send({ error: 'tshark unavailable' });
    }
    const binaryPath = ctx.tshark.path;
    const outPath = join(session.dir, `filtered-${randomUUID()}.pcapng`);
    try {
      await ctx.semaphore.run(() =>
        saveFiltered({
          binaryPath,
          inputPath: session.pcapPath,
          outputPath: outPath,
          displayFilter,
        }),
      );
    } catch (err) {
      await fsp.rm(outPath, { force: true }).catch(() => undefined);
      req.log.error({ err }, 'save-filtered failed');
      return reply.code(500).send({ error: 'フィルタ範囲の書き出しに失敗しました' });
    }

    reply.header('Content-Type', 'application/octet-stream');
    reply.header(
      'Content-Disposition',
      `attachment; filename="${downloadName(session.fileName)}"`,
    );
    const stream = createReadStream(outPath);
    stream.on('close', () => {
      void fsp.rm(outPath, { force: true }).catch(() => undefined);
    });
    return reply.send(stream);
  });

  /* --------------------------- delete ------------------------------- */
  app.delete('/api/pcap/:id', async (req, reply) => {
    const id = (req.params as { id?: string }).id;
    if (!isValidSessionId(id)) return reply.code(400).send({ error: 'invalid session id' });
    await ctx.sessions.delete(id);
    return { ok: true };
  });

  // navigator.sendBeacon は POST しか送れないため、タブクローズ時のクリーンアップ用に POST 版も用意。
  app.post('/api/pcap/:id/release', async (req, reply) => {
    const id = (req.params as { id?: string }).id;
    if (!isValidSessionId(id)) return reply.code(400).send({ error: 'invalid session id' });
    await ctx.sessions.delete(id);
    return { ok: true };
  });
}

function downloadName(fileName: string): string {
  const base = fileName.replace(/\.(pcap|pcapng|cap)$/i, '');
  // ヘッダーインジェクション防止: 英数・一部記号のみ
  const safe = base.replace(/[^\w.\- ]/g, '_').slice(0, 120) || 'capture';
  return `${safe}-filtered.pcapng`;
}
