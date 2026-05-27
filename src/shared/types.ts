// Main process <-> Renderer 共通型
// 解析結果はすべて main で組み立て、renderer には集計済みサマリだけを渡す。

export interface TsharkStatus {
  found: boolean;
  path: string | null;
  version: string | null;
  searchedPaths: string[];
}

/* ---------------------- Packet summary (lean, table用) -------------------- */

/** PacketSummary.flags bitfield. 1パケットあたり 32bit に収めて renderer 転送量を抑える。 */
export const PacketFlag = {
  Retransmission: 1 << 0,
  Reset: 1 << 1,
  SynOnly: 1 << 2,
  TlsAlert: 1 << 3,
  HttpError: 1 << 4,
  DnsError: 1 << 5,
  IcmpUnreachable: 1 << 6,
} as const;

export interface PacketSummary {
  /** tshark frame.number（1-origin） */
  num: number;
  /** epoch ms（小数で sub-ms） */
  ts: number;
  /** L3 source (IP or non-IP の場合は MAC) */
  src: string;
  /** L3 destination */
  dst: string;
  /** 最上位プロトコル（HTTP/TLS/DNS/TCP/UDP/ICMP/ARP/その他） */
  proto: string;
  /** frame.len */
  len: number;
  /** UI Info 列向け短文（最大 ~120 char） */
  info: string;
  /** PacketFlag のビット OR */
  flags: number;
  /** TCP/UDP の場合の connection id（connections 配列の index） */
  connId: number | null;
}

/* --------------------------------- Connection ---------------------------- */

export type ConnectionStatus = 'ok' | 'retx' | 'reset' | 'syn_only' | 'unidir';

export interface Connection {
  id: number;
  proto: 'tcp' | 'udp';
  /** TCP の場合のみ: tshark `tcp.stream` の値。-z follow,tcp で指定する index。 */
  tcpStreamIndex: number | null;
  src: string;
  sport: number;
  dst: string;
  dport: number;
  /** epoch ms */
  firstTs: number;
  /** epoch ms */
  lastTs: number;
  packets: number;
  /** src→dst (= "client→server" として一律扱う) */
  bytesC2S: number;
  bytesS2C: number;
  retransmissions: number;
  resets: number;
  /** 双方向データの少なくとも 1 つを観測したか */
  bidirectional: boolean;
  /** TLS Alert を見たか */
  tlsAlert: boolean;
  status: ConnectionStatus;
  events: TimelineEvent[];
}

export type TimelineEventKind =
  | 'syn'
  | 'syn_ack'
  | 'fin'
  | 'rst'
  | 'data'
  | 'retx';

export interface TimelineEvent {
  /** epoch ms */
  ts: number;
  kind: TimelineEventKind;
  /** 関連 packet の frame.number */
  num: number;
}

/* -------------------------------- Throughput ----------------------------- */

export interface ThroughputBin {
  /** epoch ms (bin の開始) */
  ts: number;
  bytes: number;
  packets: number;
}

export interface ThroughputSeries {
  binMs: number;
  bins: ThroughputBin[];
  /** 無通信区間 (連続して bytes=0 が ≥ silenceThresholdMs 続いた区間) */
  silentGaps: Array<{ startTs: number; endTs: number }>;
}

/* ---------------------------------- DNS ---------------------------------- */

export interface DnsAnswer {
  /** 観測した時刻 epoch ms */
  ts: number;
  hostname: string;
  ip: string;
}

/* --------------------------------- Errors -------------------------------- */

export type ErrorSeverity = 'critical' | 'high' | 'medium';

export type ErrorKind =
  | 'dns_nxdomain'
  | 'dns_servfail'
  | 'tcp_retx_storm'
  | 'tcp_reset'
  | 'tcp_syn_no_ack'
  | 'tls_alert'
  | 'http_error'
  | 'icmp_unreachable';

export interface ErrorRecord {
  id: number;
  severity: ErrorSeverity;
  kind: ErrorKind;
  message: string;
  /** 関連 packet frame number（あれば） */
  num: number | null;
  /** 関連 connection id（あれば） */
  connId: number | null;
}

/* -------------------------------- HTTP pairs ----------------------------- */

export interface HttpExchange {
  id: number;
  reqNum: number;
  resNum: number | null;
  method: string;
  host: string | null;
  uri: string;
  status: number | null;
  contentType: string | null;
}

/* ------------------------- Full analysis summary ------------------------- */

export interface AnalysisSummary {
  filePath: string;
  fileSize: number;
  packetCount: number;
  /** UI に渡す PacketSummary。truncated=true の場合は先頭 maxPackets 件のみ。 */
  packets: PacketSummary[];
  truncated: boolean;
  maxPackets: number;
  connections: Connection[];
  throughput: ThroughputSeries;
  errors: ErrorRecord[];
  http: HttpExchange[];
  dns: DnsAnswer[];
  /** 全 packet 中の最初の時刻 epoch ms */
  startTs: number;
  /** 全 packet 中の最後の時刻 epoch ms */
  endTs: number;
  /** main 側パース所要 秒 */
  parseSec: number;
}

/* ----------------------------- Packet detail ----------------------------- */

export interface ProtocolNode {
  name: string;
  children: ProtocolNode[];
}

export interface HexLine {
  offset: number;
  /** ちょうど 16 件 (右端は空文字パディング) */
  hex: string[];
  ascii: string;
}

export interface PacketDetail {
  num: number;
  tree: ProtocolNode[];
  hex: HexLine[];
}

/* ------------------------------- TCP stream ------------------------------ */

export interface TcpStreamChunk {
  direction: 'c2s' | 's2c';
  /** ASCII テキスト (印字不可文字は '.' に置換済み) */
  text: string;
}

export interface TcpStreamData {
  streamIndex: number;
  chunks: TcpStreamChunk[];
}

/* --------------------------------- IPC ----------------------------------- */

export interface OpenPcapResult {
  ok: boolean;
  filePath: string | null;
  summary: AnalysisSummary | null;
  error: string | null;
}

export interface SaveFilteredArgs {
  filePath: string;
  displayFilter: string;
}

export interface SaveFilteredResult {
  ok: boolean;
  outputPath: string | null;
  error: string | null;
}

export interface CopyDisplayFilterResult {
  ok: boolean;
  filter: string;
  error: string | null;
}

export const IpcChannel = {
  CheckTshark: 'tshark:check',
  SetTsharkPath: 'tshark:set-path',
  OpenPcap: 'pcap:open',
  GetPacketDetail: 'pcap:get-packet-detail',
  FollowTcpStream: 'pcap:follow-tcp-stream',
  SaveFilteredPcap: 'pcap:save-filtered',
  WriteClipboard: 'app:write-clipboard',
  OpenExternal: 'shell:open-external',
  MenuOpenPcap: 'menu:open-pcap',
  MenuCopyDisplayFilter: 'menu:copy-display-filter',
  MenuSaveFiltered: 'menu:save-filtered',
} as const;

export type IpcChannelName = (typeof IpcChannel)[keyof typeof IpcChannel];

export interface PacketDetailRequest {
  filePath: string;
  frameNumber: number;
}

export interface FollowStreamRequest {
  filePath: string;
  streamIndex: number;
}

export interface RendererApi {
  checkTshark(): Promise<TsharkStatus>;
  setTsharkPath(path: string): Promise<TsharkStatus>;
  openPcap(): Promise<OpenPcapResult>;
  getPacketDetail(req: PacketDetailRequest): Promise<PacketDetail | null>;
  followTcpStream(req: FollowStreamRequest): Promise<TcpStreamData | null>;
  saveFilteredPcap(args: SaveFilteredArgs): Promise<SaveFilteredResult>;
  writeClipboard(text: string): Promise<boolean>;
  openExternal(url: string): Promise<boolean>;
  onMenuOpenPcap(handler: () => void): () => void;
  onMenuCopyDisplayFilter(handler: () => void): () => void;
  onMenuSaveFiltered(handler: () => void): () => void;
}
