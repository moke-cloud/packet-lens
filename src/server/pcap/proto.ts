// frame.protocols のレイヤースタックから表示用プロトコル名を 1 つに正規化する。

const PROTO_PRIORITY: ReadonlyArray<[string, string]> = [
  ['http2', 'HTTP/2'],
  ['http', 'HTTP'],
  ['tls', 'TLS'],
  ['ssl', 'TLS'],
  ['dns', 'DNS'],
  ['quic', 'QUIC'],
  ['icmpv6', 'ICMPv6'],
  ['icmp', 'ICMP'],
  ['tcp', 'TCP'],
  ['udp', 'UDP'],
  ['arp', 'ARP'],
  ['ipv6', 'IPv6'],
  ['ip', 'IPv4'],
  ['eth', 'Ethernet'],
];

export function pickDisplayProtocol(framProtocols: string | undefined): string {
  if (!framProtocols) return '-';
  const lower = framProtocols.toLowerCase();
  const layers = new Set(lower.split(':'));
  for (const [key, label] of PROTO_PRIORITY) {
    if (layers.has(key)) return label;
  }
  // 何も該当しなかった場合は frame.protocols の最後の要素を素で見せる
  const last = lower.split(':').filter((s) => s.length > 0).pop();
  return last ? last.toUpperCase() : '-';
}
