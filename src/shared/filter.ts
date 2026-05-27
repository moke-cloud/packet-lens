import type { Connection } from './types';

export interface FilterClickState {
  /** 5-tuple フィルタ（Endpoints 行 / Timeline / PacketList を選んだ場合） */
  connection?: Connection | null;
  /** IP 単独フィルタ（src または dst のどちらかで一致） */
  ip?: string | null;
  /** TCP stream index 直接指定 */
  tcpStream?: number | null;
  /** 時間範囲（epoch ms） */
  timeRange?: { startMs: number; endMs: number } | null;
  /** プロトコル名（"http"/"tls"/"dns" 等） */
  protocol?: string | null;
}

/**
 * 現在の絞り込み状態を Wireshark display filter 文字列に変換する。
 * filter のシンタックスは tshark/Wireshark の `-Y` で受け付ける表現に合わせる。
 */
export function buildDisplayFilter(state: FilterClickState): string {
  const parts: string[] = [];

  if (state.connection) {
    const c = state.connection;
    const ipLayer = ipFamily(c.src);
    const portLayer = c.proto === 'tcp' ? 'tcp' : 'udp';
    parts.push(
      `((${ipLayer}.src == ${escapeIp(c.src)} && ${ipLayer}.dst == ${escapeIp(c.dst)} && ${portLayer}.srcport == ${c.sport} && ${portLayer}.dstport == ${c.dport})` +
        ` || ` +
        `(${ipLayer}.src == ${escapeIp(c.dst)} && ${ipLayer}.dst == ${escapeIp(c.src)} && ${portLayer}.srcport == ${c.dport} && ${portLayer}.dstport == ${c.sport}))`,
    );
  } else if (state.ip) {
    const layer = ipFamily(state.ip);
    parts.push(`${layer}.addr == ${escapeIp(state.ip)}`);
  }

  if (state.tcpStream !== undefined && state.tcpStream !== null) {
    parts.push(`tcp.stream eq ${state.tcpStream}`);
  }

  if (state.protocol) {
    const p = state.protocol.toLowerCase();
    if (p === 'http/2') parts.push('http2');
    else parts.push(p);
  }

  if (state.timeRange) {
    const start = (state.timeRange.startMs / 1000).toFixed(6);
    const end = (state.timeRange.endMs / 1000).toFixed(6);
    parts.push(`frame.time_epoch >= ${start} && frame.time_epoch <= ${end}`);
  }

  return parts.join(' && ');
}

function ipFamily(addr: string): 'ip' | 'ipv6' {
  return addr.includes(':') ? 'ipv6' : 'ip';
}

/** display filter は IP 値を 0-9a-fA-F:.[] のみ許可（衛生） */
function escapeIp(addr: string): string {
  return addr.replace(/[^0-9a-fA-F.:]/g, '');
}
