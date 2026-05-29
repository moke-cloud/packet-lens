import { describe, it, expect } from 'vitest';
import { Aggregator } from './aggregator';
import { flattenEkLayers } from './ek-field';

// tshark 4.x の nested ek を模した層を作るヘルパー
function frame(num: number, protocols: string, tsIso = '2023-11-14T22:13:20.000000000Z') {
  return {
    frame: {
      frame_frame_number: String(num),
      frame_frame_len: '100',
      frame_frame_time_epoch: tsIso,
      frame_frame_protocols: protocols,
    },
    eth: { eth_eth_src: 'aa:aa:aa:aa:aa:aa', eth_eth_dst: 'bb:bb:bb:bb:bb:bb' },
  };
}

function feed(agg: Aggregator, nested: Record<string, unknown>): void {
  agg.onPacket(flattenEkLayers(nested));
}

describe('Aggregator (tshark 4.x nested ek)', () => {
  it('builds connections, protocols and info lines', () => {
    const agg = new Aggregator();

    feed(agg, {
      ...frame(1, 'eth:ethertype:ip:udp:dns'),
      ip: { ip_ip_src: '192.168.0.10', ip_ip_dst: '8.8.8.8', ip_ip_proto: '17' },
      udp: { udp_udp_srcport: '49152', udp_udp_dstport: '53', udp_udp_length: '37' },
      dns: {
        dns_dns_qry_name: 'example.com',
        dns_dns_qry_type: '1',
        dns_dns_flags_response: false,
        dns_dns_flags_rcode: '0',
      },
    });

    feed(agg, {
      ...frame(2, 'eth:ethertype:ip:tcp'),
      ip: { ip_ip_src: '192.168.0.10', ip_ip_dst: '93.184.216.34', ip_ip_proto: '6' },
      tcp: {
        tcp_tcp_srcport: '49153',
        tcp_tcp_dstport: '443',
        tcp_tcp_stream: '0',
        tcp_tcp_flags: '2', // SYN (decimal)
        tcp_tcp_len: '0',
        tcp_tcp_seq: '0',
      },
    });

    const summary = agg.finalize('test.pcap', 1234, 0.01);

    expect(summary.packetCount).toBe(2);
    expect(summary.packets.map((p) => p.proto)).toEqual(['DNS', 'TCP']);
    expect(summary.packets[0]!.info).toContain('example.com');
    expect(summary.packets[1]!.info).toContain('SYN');
    expect(summary.connections).toHaveLength(2);

    const tcpConn = summary.connections.find((c) => c.proto === 'tcp')!;
    expect(tcpConn.tcpStreamIndex).toBe(0);
    expect(tcpConn.dport).toBe(443);
    // SYN に応答が無い → finalize で syn_no_ack エラー
    expect(summary.errors.some((e) => e.kind === 'tcp_syn_no_ack')).toBe(true);
  });

  it('detects DNS NXDOMAIN as an error and records A answers', () => {
    const agg = new Aggregator();
    feed(agg, {
      ...frame(1, 'eth:ethertype:ip:udp:dns'),
      ip: { ip_ip_src: '8.8.8.8', ip_ip_dst: '192.168.0.10', ip_ip_proto: '17' },
      udp: { udp_udp_srcport: '53', udp_udp_dstport: '49152', udp_udp_length: '60' },
      dns: {
        dns_dns_qry_name: 'nope.invalid',
        dns_dns_flags_response: true,
        dns_dns_flags_rcode: '3', // NXDOMAIN
      },
    });
    feed(agg, {
      ...frame(2, 'eth:ethertype:ip:udp:dns'),
      ip: { ip_ip_src: '8.8.8.8', ip_ip_dst: '192.168.0.10', ip_ip_proto: '17' },
      udp: { udp_udp_srcport: '53', udp_udp_dstport: '49152', udp_udp_length: '80' },
      dns: {
        dns_dns_qry_name: 'example.com',
        dns_dns_flags_response: true,
        dns_dns_flags_rcode: '0',
        dns_dns_a: ['93.184.216.34', '93.184.216.35'],
        dns_dns_resp_name: 'example.com',
      },
    });

    const summary = agg.finalize('dns.pcap', 0, 0);
    expect(summary.errors.some((e) => e.kind === 'dns_nxdomain')).toBe(true);
    expect(summary.dns).toHaveLength(2);
    expect(summary.dns[0]).toMatchObject({ hostname: 'example.com', ip: '93.184.216.34' });
    // response フラグ (boolean true) が info 行に反映される
    expect(summary.packets[0]!.info).toContain('Response');
  });

  it('detects TCP RST and retransmission (null-valued FT_NONE field)', () => {
    const agg = new Aggregator();
    // RST
    feed(agg, {
      ...frame(1, 'eth:ethertype:ip:tcp'),
      ip: { ip_ip_src: '10.0.0.1', ip_ip_dst: '10.0.0.2', ip_ip_proto: '6' },
      tcp: {
        tcp_tcp_srcport: '5000',
        tcp_tcp_dstport: '80',
        tcp_tcp_stream: '7',
        tcp_tcp_flags: '4', // RST
        tcp_tcp_len: '0',
      },
    });
    // retransmission — tshark は FT_NONE を null で出す
    feed(agg, {
      ...frame(2, 'eth:ethertype:ip:tcp'),
      ip: { ip_ip_src: '10.0.0.3', ip_ip_dst: '10.0.0.4', ip_ip_proto: '6' },
      tcp: {
        tcp_tcp_srcport: '6000',
        tcp_tcp_dstport: '80',
        tcp_tcp_stream: '8',
        tcp_tcp_flags: '16', // ACK
        tcp_tcp_len: '100',
        tcp_tcp_analysis_retransmission: null,
      },
    });

    const summary = agg.finalize('tcp.pcap', 0, 0);
    expect(summary.errors.some((e) => e.kind === 'tcp_reset')).toBe(true);
    const rstConn = summary.connections.find((c) => c.dport === 80 && c.sport === 5000)!;
    expect(rstConn.status).toBe('reset');
    const retxConn = summary.connections.find((c) => c.sport === 6000)!;
    expect(retxConn.retransmissions).toBe(1);
  });

  it('flags ICMPv6 Destination Unreachable', () => {
    const agg = new Aggregator();
    feed(agg, {
      ...frame(1, 'eth:ethertype:ipv6:icmpv6'),
      ipv6: { ipv6_ipv6_src: 'fe80::1', ipv6_ipv6_dst: 'fe80::2' },
      icmpv6: { icmpv6_icmpv6_type: '1', icmpv6_icmpv6_code: '3' },
    });
    const summary = agg.finalize('v6.pcap', 0, 0);
    expect(summary.errors.some((e) => e.kind === 'icmp_unreachable')).toBe(true);
    expect(summary.packets[0]!.proto).toBe('ICMPv6');
  });

  it('detects a TLS alert even when it is not the first record in the frame', () => {
    // 1 フレームに複数 TLS レコード → content_type は配列。alert(21) が先頭でなくても検出する。
    const agg = new Aggregator();
    feed(agg, {
      ...frame(1, 'eth:ethertype:ip:tcp:tls'),
      ip: { ip_ip_src: '1.1.1.1', ip_ip_dst: '2.2.2.2', ip_ip_proto: '6' },
      tcp: {
        tcp_tcp_srcport: '443',
        tcp_tcp_dstport: '50000',
        tcp_tcp_stream: '0',
        tcp_tcp_flags: '24',
        tcp_tcp_len: '60',
      },
      tls: { tls_tls_record_content_type: ['23', '21'] },
    });
    const summary = agg.finalize('tls.pcap', 0, 0);
    expect(summary.errors.some((e) => e.kind === 'tls_alert')).toBe(true);
    const conn = summary.connections.find((c) => c.proto === 'tcp')!;
    expect(conn.tlsAlert).toBe(true);
  });
});
