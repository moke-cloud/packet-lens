import { describe, it, expect } from 'vitest';
import {
  sniffPcapKind,
  checkDisplayFilter,
  isValidSessionId,
  parseFrameNumber,
  parseStreamIndex,
} from './validate';

function buf(...bytes: number[]): Buffer {
  return Buffer.from(bytes);
}

describe('sniffPcapKind', () => {
  it('classic libpcap microsecond (both endians)', () => {
    expect(sniffPcapKind(buf(0xd4, 0xc3, 0xb2, 0xa1, 0, 0, 0, 0))).toBe('pcap'); // LE
    expect(sniffPcapKind(buf(0xa1, 0xb2, 0xc3, 0xd4, 0, 0, 0, 0))).toBe('pcap'); // BE
  });

  it('libpcap nanosecond (both endians)', () => {
    expect(sniffPcapKind(buf(0x4d, 0x3c, 0xb2, 0xa1, 0, 0, 0, 0))).toBe('pcap'); // LE
    expect(sniffPcapKind(buf(0xa1, 0xb2, 0x3c, 0x4d, 0, 0, 0, 0))).toBe('pcap'); // BE
  });

  it('pcapng SHB with byte-order magic (both endians)', () => {
    // 0a0d0d0a <len> 1a2b3c4d ...
    const be = buf(0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0x1c, 0x1a, 0x2b, 0x3c, 0x4d);
    const le = buf(0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0x1c, 0x4d, 0x3c, 0x2b, 0x1a);
    expect(sniffPcapKind(be)).toBe('pcapng');
    expect(sniffPcapKind(le)).toBe('pcapng');
  });

  it('rejects pcapng without valid byte-order magic', () => {
    expect(sniffPcapKind(buf(0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0x1c, 0, 0, 0, 0))).toBeNull();
  });

  it('rejects non-pcap and too-short buffers', () => {
    expect(sniffPcapKind(buf(0x7f, 0x45, 0x4c, 0x46))).toBeNull(); // ELF
    expect(sniffPcapKind(buf(0x50, 0x4b, 0x03, 0x04))).toBeNull(); // ZIP
    expect(sniffPcapKind(buf(0x01, 0x02))).toBeNull(); // too short
    expect(sniffPcapKind(Buffer.alloc(0))).toBeNull();
  });
});

describe('checkDisplayFilter', () => {
  it('allows empty filter (= no filter)', () => {
    expect(checkDisplayFilter('').ok).toBe(true);
  });

  it('allows normal Wireshark expressions', () => {
    expect(checkDisplayFilter('ip.addr == 192.168.0.1 && tcp.port == 443').ok).toBe(true);
    expect(checkDisplayFilter('tcp.stream eq 3 || udp').ok).toBe(true);
    expect(checkDisplayFilter('http.request.method == "GET"').ok).toBe(true);
  });

  it('rejects option injection (leading dash)', () => {
    expect(checkDisplayFilter('-r /etc/passwd').ok).toBe(false);
    expect(checkDisplayFilter('   -w out').ok).toBe(false);
  });

  it('rejects shell/metacharacters outside the allowlist', () => {
    expect(checkDisplayFilter('ip; rm -rf /').ok).toBe(false);
    expect(checkDisplayFilter('$(whoami)').ok).toBe(false);
    expect(checkDisplayFilter('a `id`').ok).toBe(false);
    expect(checkDisplayFilter('a\\b').ok).toBe(false);
  });

  it('rejects over-long filters and non-strings', () => {
    expect(checkDisplayFilter('a'.repeat(5000)).ok).toBe(false);
    expect(checkDisplayFilter(42 as unknown).ok).toBe(false);
    expect(checkDisplayFilter(null as unknown).ok).toBe(false);
  });
});

describe('isValidSessionId', () => {
  it('accepts UUID v4', () => {
    expect(isValidSessionId('5c7d0a0a-008f-4e61-aef0-9e8ada39a9be')).toBe(true);
  });
  it('rejects non-uuid and traversal attempts', () => {
    expect(isValidSessionId('abc')).toBe(false);
    expect(isValidSessionId('../../etc/passwd')).toBe(false);
    expect(isValidSessionId('5c7d0a0a008f4e61aef09e8ada39a9be')).toBe(false);
    expect(isValidSessionId(123 as unknown)).toBe(false);
    expect(isValidSessionId(undefined)).toBe(false);
  });
});

describe('parseFrameNumber / parseStreamIndex', () => {
  it('frame number range 1..10,000,000', () => {
    expect(parseFrameNumber('1')).toBe(1);
    expect(parseFrameNumber(42)).toBe(42);
    expect(parseFrameNumber('0')).toBeNull();
    expect(parseFrameNumber('1.5')).toBeNull();
    expect(parseFrameNumber('20000000')).toBeNull();
    expect(parseFrameNumber('abc')).toBeNull();
  });
  it('stream index range 0..1,000,000', () => {
    expect(parseStreamIndex('0')).toBe(0);
    expect(parseStreamIndex(5)).toBe(5);
    expect(parseStreamIndex('-1')).toBeNull();
    expect(parseStreamIndex('2000000')).toBeNull();
  });
});
