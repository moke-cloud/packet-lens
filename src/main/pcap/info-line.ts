import { getStr, parseHexFlags, TcpFlag } from './ek-field';
import type { EkLayers } from './ek-field';

const MAX_INFO_LEN = 140;

function clip(s: string): string {
  if (s.length <= MAX_INFO_LEN) return s;
  return s.slice(0, MAX_INFO_LEN - 1) + '…';
}

function tcpFlagsString(flags: number): string {
  const out: string[] = [];
  if (flags & TcpFlag.SYN) out.push('SYN');
  if (flags & TcpFlag.ACK) out.push('ACK');
  if (flags & TcpFlag.FIN) out.push('FIN');
  if (flags & TcpFlag.RST) out.push('RST');
  if (flags & TcpFlag.PSH) out.push('PSH');
  return out.length === 0 ? '-' : out.join(',');
}

/**
 * Wireshark の Info 列を簡易再現する。
 * プロトコル別に最小限。読みやすさ優先で fields は欲張らない。
 */
export function buildInfoLine(proto: string, layers: EkLayers): string {
  switch (proto) {
    case 'HTTP': {
      const method = getStr(layers, 'http_http_request_method');
      const uri = getStr(layers, 'http_http_request_uri', 'http_http_request_full_uri');
      const status = getStr(layers, 'http_http_response_code');
      const reason = getStr(layers, 'http_http_response_phrase', 'http_http_response_code_desc');
      if (method && uri) return clip(`${method} ${uri}`);
      if (status) return clip(`HTTP ${status}${reason ? ' ' + reason : ''}`);
      return 'HTTP';
    }
    case 'HTTP/2': {
      const m = getStr(layers, 'http2_http2_headers_method', 'http2_http2_request_method');
      const path = getStr(layers, 'http2_http2_headers_path');
      const status = getStr(layers, 'http2_http2_headers_status');
      if (m && path) return clip(`${m} ${path}`);
      if (status) return clip(`HTTP/2 ${status}`);
      return 'HTTP/2';
    }
    case 'TLS': {
      const handshake = getStr(layers, 'tls_tls_handshake_type');
      if (handshake === '1') return 'Client Hello';
      if (handshake === '2') return 'Server Hello';
      const ct = getStr(layers, 'tls_tls_record_content_type');
      if (ct === '21') {
        const desc = getStr(layers, 'tls_tls_alert_message_desc');
        return clip(`TLS Alert${desc ? ': ' + desc : ''}`);
      }
      if (ct === '23') return 'Application Data';
      return 'TLS';
    }
    case 'DNS': {
      const q = getStr(layers, 'dns_dns_qry_name');
      const qtype = getStr(layers, 'dns_dns_qry_type');
      const isResp = getStr(layers, 'dns_dns_flags_response') === '1';
      const rcode = getStr(layers, 'dns_dns_flags_rcode');
      if (isResp) {
        return clip(`Response ${q ?? ''}${rcode && rcode !== '0' ? ' rcode=' + rcode : ''}`);
      }
      return clip(`Query ${q ?? ''}${qtype ? ' type=' + qtype : ''}`);
    }
    case 'TCP': {
      const sport = getStr(layers, 'tcp_tcp_srcport');
      const dport = getStr(layers, 'tcp_tcp_dstport');
      const flags = parseHexFlags(getStr(layers, 'tcp_tcp_flags'));
      const seq = getStr(layers, 'tcp_tcp_seq');
      const len = getStr(layers, 'tcp_tcp_len');
      return clip(
        `${sport ?? '?'} → ${dport ?? '?'} [${tcpFlagsString(flags)}]${seq ? ' seq=' + seq : ''}${len ? ' len=' + len : ''}`,
      );
    }
    case 'UDP': {
      const sport = getStr(layers, 'udp_udp_srcport');
      const dport = getStr(layers, 'udp_udp_dstport');
      const len = getStr(layers, 'udp_udp_length');
      return clip(`${sport ?? '?'} → ${dport ?? '?'}${len ? ' len=' + len : ''}`);
    }
    case 'ICMP': {
      const t = getStr(layers, 'icmp_icmp_type');
      if (t === '0') return 'Echo (ping) reply';
      if (t === '8') return 'Echo (ping) request';
      if (t === '3') {
        const code = getStr(layers, 'icmp_icmp_code');
        return clip(`Destination unreachable${code ? ' code=' + code : ''}`);
      }
      return clip(`ICMP type=${t ?? '?'}`);
    }
    case 'ICMPv6': {
      const t = getStr(layers, 'icmpv6_icmpv6_type');
      if (t === '128') return 'Echo Request';
      if (t === '129') return 'Echo Reply';
      if (t === '1') return 'Destination Unreachable';
      return clip(`ICMPv6 type=${t ?? '?'}`);
    }
    case 'ARP': {
      const op = getStr(layers, 'arp_arp_opcode');
      const target = getStr(layers, 'arp_arp_dst_proto_ipv4');
      if (op === '1') return clip(`Who has ${target ?? '?'}?`);
      if (op === '2') {
        const sender = getStr(layers, 'arp_arp_src_proto_ipv4');
        const senderHw = getStr(layers, 'arp_arp_src_hw_mac');
        return clip(`${sender ?? '?'} is at ${senderHw ?? '?'}`);
      }
      return clip(`ARP op=${op ?? '?'}`);
    }
    default:
      return '-';
  }
}
