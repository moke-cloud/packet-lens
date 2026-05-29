import type {
  AnalysisSummary,
  Connection,
  ConnectionStatus,
  ErrorRecord,
  HttpExchange,
  PacketSummary,
  ThroughputBin,
  TimelineEvent,
} from '../../shared/types';
import { PacketFlag } from '../../shared/types';
import {
  getNum,
  getStr,
  getStrArr,
  hasField,
  parseEpochMs,
  parseHexFlags,
  TcpFlag,
  type EkLayers,
} from './ek-field';
import { pickDisplayProtocol } from './proto';
import { buildInfoLine } from './info-line';
import { DnsRecorder } from './dns';

const MAX_PACKETS_TO_RENDERER = 200_000;
const MAX_DNS_RECORDS = 5_000;
const MAX_ERRORS = 5_000;
const MAX_HTTP_EXCHANGES = 5_000;
const THROUGHPUT_BIN_MS = 1000;
const SILENCE_GAP_MS = 3000;
const RETX_STORM_THRESHOLD = 5;
// メモリ枯渇 DoS 防止: 細工された pcap (大量の固有フロー / 時間幅) で内部状態が無制限に膨らまないよう上限を設ける。
const MAX_CONNECTIONS = 200_000;
const MAX_EVENTS_PER_CONN = 2_000;
const MAX_THROUGHPUT_BINS = 200_000;
const MAX_SYN_NO_ACK_ERRORS = 200;

interface PendingHttpRequest {
  exchangeId: number;
  reqNum: number;
  method: string;
  uri: string;
  host: string | null;
}

/** SYN を送ったストリーム単位の状態。SYN_ACK 観測で消化。 */
interface SynState {
  num: number;
  ts: number;
  connId: number;
  ackSeen: boolean;
}

export class Aggregator {
  private readonly packets: PacketSummary[] = [];
  private packetCountAll = 0;
  private truncated = false;

  private readonly connections: Connection[] = [];
  private readonly connKeyToId = new Map<string, number>();

  /** TCP stream index (tshark の tcp.stream) -> connection id */
  private readonly tcpStreamToConn = new Map<number, number>();

  private readonly pendingHttpByStream = new Map<number, PendingHttpRequest>();
  private readonly httpExchanges: HttpExchange[] = [];
  private readonly errors: ErrorRecord[] = [];
  private readonly dns = new DnsRecorder();
  private readonly retransmitCount = new Map<number, number>();
  private readonly synWithoutAck = new Map<number, SynState>();

  private startTs = Infinity;
  private endTs = -Infinity;

  /** 1秒粒度ビン: throughputBins[binIndex] = ThroughputBin */
  private readonly throughputBins = new Map<number, ThroughputBin>();

  onPacket(layers: EkLayers): void {
    this.packetCountAll++;

    const ts = parseEpochMs(getStr(layers, 'frame_frame_time_epoch'));
    if (ts < this.startTs) this.startTs = ts;
    if (ts > this.endTs) this.endTs = ts;

    const frameNum = getNum(layers, 'frame_frame_number') ?? this.packetCountAll;
    const frameLen = getNum(layers, 'frame_frame_len', 'frame_frame_cap_len') ?? 0;
    const protoStack = getStr(layers, 'frame_frame_protocols');
    const proto = pickDisplayProtocol(protoStack);

    // L3 addresses (IPv4/IPv6 優先、無ければ MAC)
    const ipSrc = getStr(layers, 'ip_ip_src', 'ip_src');
    const ipDst = getStr(layers, 'ip_ip_dst', 'ip_dst');
    const ip6Src = getStr(layers, 'ipv6_ipv6_src', 'ipv6_src');
    const ip6Dst = getStr(layers, 'ipv6_ipv6_dst', 'ipv6_dst');
    const ethSrc = getStr(layers, 'eth_eth_src');
    const ethDst = getStr(layers, 'eth_eth_dst');
    const src = ipSrc ?? ip6Src ?? ethSrc ?? '-';
    const dst = ipDst ?? ip6Dst ?? ethDst ?? '-';

    let flags = 0;
    let connId: number | null = null;

    // ---- Throughput bin ----
    this.addToThroughput(ts, frameLen);

    // ---- Protocol-specific handling ----
    if (proto === 'TCP' || protoStack?.includes('tcp')) {
      const tcpResult = this.handleTcp(layers, ts, frameNum, src, dst, frameLen);
      connId = tcpResult.connId;
      flags |= tcpResult.flags;
    } else if (proto === 'UDP' || protoStack?.includes('udp')) {
      connId = this.handleUdp(layers, ts, src, dst, frameLen);
    }

    if (proto === 'DNS' || protoStack?.includes('dns')) {
      const { rcode, qname } = this.dns.observe(layers, ts);
      if (rcode === 3) {
        flags |= PacketFlag.DnsError;
        this.pushError({
          severity: 'high',
          kind: 'dns_nxdomain',
          message: `DNS NXDOMAIN: ${qname ?? 'unknown'}`,
          num: frameNum,
          connId,
        });
      } else if (rcode === 2) {
        flags |= PacketFlag.DnsError;
        this.pushError({
          severity: 'high',
          kind: 'dns_servfail',
          message: `DNS SERVFAIL: ${qname ?? 'unknown'}`,
          num: frameNum,
          connId,
        });
      }
    }

    if (proto === 'TLS' || protoStack?.includes('tls') || protoStack?.includes('ssl')) {
      // 1 フレームに複数 TLS レコードがあると content_type は配列になる。全要素を見る。
      const cts = getStrArr(layers, 'tls_tls_record_content_type');
      if (cts.includes('21')) {
        flags |= PacketFlag.TlsAlert;
        const desc = getStr(layers, 'tls_tls_alert_message_desc');
        this.pushError({
          severity: 'high',
          kind: 'tls_alert',
          message: `TLS Alert${desc ? ': ' + desc : ''}`,
          num: frameNum,
          connId,
        });
        const c = connId !== null ? this.connections[connId] : undefined;
        if (c) c.tlsAlert = true;
      }
    }

    if (proto === 'HTTP' || protoStack?.includes('http')) {
      this.handleHttp(layers, frameNum);
      const code = getNum(layers, 'http_http_response_code');
      if (code !== undefined && code >= 400) {
        flags |= PacketFlag.HttpError;
        this.pushError({
          severity: code >= 500 ? 'high' : 'medium',
          kind: 'http_error',
          message: `HTTP ${code}`,
          num: frameNum,
          connId,
        });
      }
    }

    if (proto === 'ICMP') {
      const t = getStr(layers, 'icmp_icmp_type');
      if (t === '3') {
        flags |= PacketFlag.IcmpUnreachable;
        const code = getStr(layers, 'icmp_icmp_code');
        this.pushError({
          severity: 'high',
          kind: 'icmp_unreachable',
          message: `ICMP Destination Unreachable${code ? ' code=' + code : ''}`,
          num: frameNum,
          connId,
        });
      }
    }

    if (proto === 'ICMPv6') {
      const t = getStr(layers, 'icmpv6_icmpv6_type');
      if (t === '1') {
        // ICMPv6 Destination Unreachable
        flags |= PacketFlag.IcmpUnreachable;
        const code = getStr(layers, 'icmpv6_icmpv6_code');
        this.pushError({
          severity: 'high',
          kind: 'icmp_unreachable',
          message: `ICMPv6 Destination Unreachable${code ? ' code=' + code : ''}`,
          num: frameNum,
          connId,
        });
      }
    }

    // ---- PacketSummary 追加（cap 到達後は捨てる） ----
    if (this.packets.length < MAX_PACKETS_TO_RENDERER) {
      this.packets.push({
        num: frameNum,
        ts,
        src,
        dst,
        proto,
        len: frameLen,
        info: buildInfoLine(proto, layers),
        flags,
        connId,
      });
    } else {
      this.truncated = true;
    }
  }

  /* --------------------------------- TCP --------------------------------- */

  private handleTcp(
    layers: EkLayers,
    ts: number,
    num: number,
    src: string,
    dst: string,
    frameLen: number,
  ): { connId: number | null; flags: number } {
    const sport = getNum(layers, 'tcp_tcp_srcport');
    const dport = getNum(layers, 'tcp_tcp_dstport');
    const streamIdx = getNum(layers, 'tcp_tcp_stream');
    if (sport === undefined || dport === undefined) {
      return { connId: null, flags: 0 };
    }

    let connId: number | null;
    if (streamIdx !== undefined && this.tcpStreamToConn.has(streamIdx)) {
      connId = this.tcpStreamToConn.get(streamIdx)!;
    } else {
      connId = this.getOrCreateConnection('tcp', src, sport, dst, dport, ts);
      if (connId !== null && streamIdx !== undefined) {
        this.tcpStreamToConn.set(streamIdx, connId);
        const created = this.connections[connId];
        if (created && created.tcpStreamIndex === null) {
          created.tcpStreamIndex = streamIdx;
        }
      }
    }
    if (connId === null) return { connId: null, flags: 0 };

    const conn = this.connections[connId]!;
    conn.lastTs = ts;
    conn.packets++;
    if (src === conn.src && sport === conn.sport) {
      conn.bytesC2S += frameLen;
    } else {
      conn.bytesS2C += frameLen;
      conn.bidirectional = true;
    }

    const tcpFlags = parseHexFlags(getStr(layers, 'tcp_tcp_flags'));
    const tcpLen = getNum(layers, 'tcp_tcp_len') ?? 0;
    let outFlags = 0;

    const isSyn = (tcpFlags & TcpFlag.SYN) !== 0;
    const isAck = (tcpFlags & TcpFlag.ACK) !== 0;
    const isRst = (tcpFlags & TcpFlag.RST) !== 0;
    const isFin = (tcpFlags & TcpFlag.FIN) !== 0;

    if (isRst) {
      conn.resets++;
      outFlags |= PacketFlag.Reset;
      this.pushEvent(conn, { ts, kind: 'rst', num });
      this.pushError({
        severity: 'high',
        kind: 'tcp_reset',
        message: `TCP RST ${conn.src}:${conn.sport} ↔ ${conn.dst}:${conn.dport}`,
        num,
        connId,
      });
    }

    if (isSyn && !isAck) {
      this.pushEvent(conn, { ts, kind: 'syn', num });
      this.synWithoutAck.set(connId, { num, ts, connId, ackSeen: false });
    } else if (isSyn && isAck) {
      this.pushEvent(conn, { ts, kind: 'syn_ack', num });
      this.synWithoutAck.delete(connId);
    } else if (isFin) {
      this.pushEvent(conn, { ts, kind: 'fin', num });
    }

    const isRetx = hasField(
      layers,
      'tcp_tcp_analysis_retransmission',
      'tcp_tcp_analysis_fast_retransmission',
      'tcp_tcp_analysis_spurious_retransmission',
    );
    if (isRetx) {
      conn.retransmissions++;
      outFlags |= PacketFlag.Retransmission;
      this.pushEvent(conn, { ts, kind: 'retx', num });
      const c = (this.retransmitCount.get(connId) ?? 0) + 1;
      this.retransmitCount.set(connId, c);
      if (c === RETX_STORM_THRESHOLD) {
        this.pushError({
          severity: 'medium',
          kind: 'tcp_retx_storm',
          message: `TCP 再送 ${RETX_STORM_THRESHOLD} 回以上: ${conn.src}:${conn.sport} ↔ ${conn.dst}:${conn.dport}`,
          num,
          connId,
        });
      }
    } else if (tcpLen > 0) {
      this.pushEvent(conn, { ts, kind: 'data', num });
    }

    return { connId, flags: outFlags };
  }

  /* --------------------------------- UDP --------------------------------- */

  private handleUdp(
    layers: EkLayers,
    ts: number,
    src: string,
    dst: string,
    frameLen: number,
  ): number | null {
    const sport = getNum(layers, 'udp_udp_srcport');
    const dport = getNum(layers, 'udp_udp_dstport');
    if (sport === undefined || dport === undefined) return null;

    const connId = this.getOrCreateConnection('udp', src, sport, dst, dport, ts);
    if (connId === null) return null;
    const conn = this.connections[connId]!;
    conn.lastTs = ts;
    conn.packets++;
    if (src === conn.src && sport === conn.sport) {
      conn.bytesC2S += frameLen;
    } else {
      conn.bytesS2C += frameLen;
      conn.bidirectional = true;
    }
    return connId;
  }

  private getOrCreateConnection(
    proto: 'tcp' | 'udp',
    src: string,
    sport: number,
    dst: string,
    dport: number,
    ts: number,
  ): number | null {
    const key = makeConnKey(proto, src, sport, dst, dport);
    const existing = this.connKeyToId.get(key);
    if (existing !== undefined) return existing;

    // 接続数上限。超過後は新規フローを追跡しない（DoS 保護）。
    if (this.connections.length >= MAX_CONNECTIONS) {
      this.truncated = true;
      return null;
    }

    const id = this.connections.length;
    const conn: Connection = {
      id,
      proto,
      tcpStreamIndex: null,
      src,
      sport,
      dst,
      dport,
      firstTs: ts,
      lastTs: ts,
      packets: 0,
      bytesC2S: 0,
      bytesS2C: 0,
      retransmissions: 0,
      resets: 0,
      bidirectional: false,
      tlsAlert: false,
      status: 'unidir',
      events: [],
    };
    this.connections.push(conn);
    this.connKeyToId.set(key, id);
    return id;
  }

  /* --------------------------------- HTTP -------------------------------- */

  private handleHttp(layers: EkLayers, frameNum: number): void {
    const streamIdx = getNum(layers, 'tcp_tcp_stream');
    if (streamIdx === undefined) return;

    const method = getStr(layers, 'http_http_request_method');
    const uri = getStr(layers, 'http_http_request_uri', 'http_http_request_full_uri');
    if (method && uri) {
      const host = getStr(layers, 'http_http_host') ?? null;
      const id = this.httpExchanges.length;
      const pending: PendingHttpRequest = {
        exchangeId: id,
        reqNum: frameNum,
        method,
        uri,
        host,
      };
      this.pendingHttpByStream.set(streamIdx, pending);
      if (this.httpExchanges.length < MAX_HTTP_EXCHANGES) {
        this.httpExchanges.push({
          id,
          reqNum: frameNum,
          resNum: null,
          method,
          host,
          uri,
          status: null,
          contentType: null,
        });
      }
      return;
    }

    const code = getNum(layers, 'http_http_response_code');
    if (code !== undefined) {
      const pending = this.pendingHttpByStream.get(streamIdx);
      const ct = getStr(layers, 'http_http_content_type') ?? null;
      if (pending) {
        const ex = this.httpExchanges[pending.exchangeId];
        if (ex) {
          ex.resNum = frameNum;
          ex.status = code;
          ex.contentType = ct;
        }
        this.pendingHttpByStream.delete(streamIdx);
      } else if (this.httpExchanges.length < MAX_HTTP_EXCHANGES) {
        // Request 未観測の Response (途中キャプチャ)
        this.httpExchanges.push({
          id: this.httpExchanges.length,
          reqNum: frameNum,
          resNum: frameNum,
          method: '?',
          host: null,
          uri: '?',
          status: code,
          contentType: ct,
        });
      }
    }
  }

  /* -------------------------------- Errors ------------------------------- */

  private pushError(err: Omit<ErrorRecord, 'id'>): void {
    if (this.errors.length >= MAX_ERRORS) return;
    this.errors.push({ id: this.errors.length, ...err });
  }

  /** Connection.events を上限付きで追加（1 接続が無制限に膨らむのを防ぐ）。 */
  private pushEvent(conn: Connection, ev: TimelineEvent): void {
    if (conn.events.length < MAX_EVENTS_PER_CONN) conn.events.push(ev);
  }

  /* ------------------------------ Throughput ----------------------------- */

  private addToThroughput(ts: number, bytes: number): void {
    const binStart = Math.floor(ts / THROUGHPUT_BIN_MS) * THROUGHPUT_BIN_MS;
    const existing = this.throughputBins.get(binStart);
    if (existing) {
      existing.bytes += bytes;
      existing.packets++;
    } else if (this.throughputBins.size < MAX_THROUGHPUT_BINS) {
      this.throughputBins.set(binStart, { ts: binStart, bytes, packets: 1 });
    } else {
      this.truncated = true;
    }
  }

  /* ------------------------------- Finalize ------------------------------ */

  finalize(filePath: string, fileSize: number, parseSec: number): AnalysisSummary {
    // Connection.status を確定
    for (const c of this.connections) {
      c.status = computeStatus(c);
    }
    // SYN だけ送って ACK 来なかった接続を error にする。
    // 途中キャプチャ等で大量発生しうるので件数を上限でキャップ（Errors パネルの氾濫防止）。
    let synNoAckCount = 0;
    for (const [connId, syn] of this.synWithoutAck.entries()) {
      if (synNoAckCount >= MAX_SYN_NO_ACK_ERRORS) break;
      const conn = this.connections[connId];
      if (!conn) continue;
      if (!conn.bidirectional) {
        synNoAckCount++;
        this.pushError({
          severity: 'high',
          kind: 'tcp_syn_no_ack',
          message: `TCP SYN に応答なし: ${conn.src}:${conn.sport} → ${conn.dst}:${conn.dport}`,
          num: syn.num,
          connId,
        });
      }
    }

    // throughput を時系列順に整列
    const sortedBins = [...this.throughputBins.values()].sort((a, b) => a.ts - b.ts);

    // 無通信区間検出 (前後 bin の隙間が SILENCE_GAP_MS 以上)
    const silentGaps: Array<{ startTs: number; endTs: number }> = [];
    for (let i = 1; i < sortedBins.length; i++) {
      const prev = sortedBins[i - 1]!;
      const cur = sortedBins[i]!;
      const gap = cur.ts - (prev.ts + THROUGHPUT_BIN_MS);
      if (gap >= SILENCE_GAP_MS) {
        silentGaps.push({ startTs: prev.ts + THROUGHPUT_BIN_MS, endTs: cur.ts });
      }
    }

    return {
      filePath,
      fileSize,
      packetCount: this.packetCountAll,
      packets: this.packets,
      truncated: this.truncated,
      maxPackets: MAX_PACKETS_TO_RENDERER,
      connections: this.connections,
      throughput: { binMs: THROUGHPUT_BIN_MS, bins: sortedBins, silentGaps },
      errors: this.errors,
      http: this.httpExchanges,
      dns: this.dns.list(MAX_DNS_RECORDS),
      startTs: Number.isFinite(this.startTs) ? this.startTs : 0,
      endTs: Number.isFinite(this.endTs) ? this.endTs : 0,
      parseSec,
    };
  }
}

function makeConnKey(
  proto: 'tcp' | 'udp',
  src: string,
  sport: number,
  dst: string,
  dport: number,
): string {
  // 双方向で同じキーになるよう正規化
  const a = `${src}:${sport}`;
  const b = `${dst}:${dport}`;
  const [lo, hi] = a < b ? [a, b] : [b, a];
  return `${proto}|${lo}|${hi}`;
}

function computeStatus(c: Connection): ConnectionStatus {
  if (c.resets > 0) return 'reset';
  if (c.tlsAlert) return 'reset';
  if (c.proto === 'tcp' && !c.bidirectional && c.packets > 0) return 'syn_only';
  if (!c.bidirectional) return 'unidir';
  if (c.retransmissions > 0) return 'retx';
  return 'ok';
}
