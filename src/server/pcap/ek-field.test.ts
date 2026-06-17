import { describe, it, expect } from 'vitest';
import {
  flattenEkLayers,
  getStr,
  getStrArr,
  getNum,
  hasField,
  parseEpochMs,
  parseHexFlags,
} from './ek-field';

describe('flattenEkLayers', () => {
  it('flattens nested tshark 4.x ek layers one level', () => {
    const nested = {
      frame: { frame_frame_number: '1', frame_frame_protocols: 'eth:ip:tcp' },
      ip: { ip_ip_src: '10.0.0.1', ip_ip_dst: '10.0.0.2' },
      tcp: { tcp_tcp_srcport: '1234', tcp_tcp_flags: '2' },
    };
    const flat = flattenEkLayers(nested);
    expect(flat.frame_frame_number).toBe('1');
    expect(flat.ip_ip_src).toBe('10.0.0.1');
    expect(flat.tcp_tcp_srcport).toBe('1234');
  });

  it('leaves an already-flat (older tshark) layers object intact', () => {
    const flat = { ip_ip_src: '10.0.0.1', frame_frame_protocols: 'eth:ip' };
    expect(flattenEkLayers(flat)).toEqual(flat);
  });

  it('preserves array-valued fields', () => {
    const nested = { ip: { ip_ip_addr: ['1.1.1.1', '2.2.2.2'] } };
    expect(flattenEkLayers(nested).ip_ip_addr).toEqual(['1.1.1.1', '2.2.2.2']);
  });

  it('keeps the first occurrence on duplicate inner keys (tunneled frames)', () => {
    // 同名フィールドが二度出る（IP-in-IP 等）→ 外側=先頭を優先し後勝ちしない
    const nested = {
      ip: { ip_ip_src: 'OUTER', ip_ip_dst: 'OUTER_DST' },
      'ip_2': { ip_ip_src: 'INNER' },
    };
    const flat = flattenEkLayers(nested);
    expect(flat.ip_ip_src).toBe('OUTER');
    expect(flat.ip_ip_dst).toBe('OUTER_DST');
  });
});

describe('getStr coercion', () => {
  it('returns strings, coerces numbers and booleans', () => {
    expect(getStr({ a: 'x' }, 'a')).toBe('x');
    expect(getStr({ a: 42 }, 'a')).toBe('42');
    expect(getStr({ a: true }, 'a')).toBe('1');
    expect(getStr({ a: false }, 'a')).toBe('0');
    expect(getStr({ a: '' }, 'a')).toBeUndefined();
    expect(getStr({ a: null }, 'a')).toBeUndefined();
  });
  it('takes first array element and tries fallback names', () => {
    expect(getStr({ a: ['p', 'q'] }, 'a')).toBe('p');
    expect(getStr({ b: 'y' }, 'a', 'b')).toBe('y');
  });
});

describe('getStrArr / getNum', () => {
  it('collects array and scalar values as strings', () => {
    expect(getStrArr({ a: ['1', '2'] }, 'a')).toEqual(['1', '2']);
    expect(getStrArr({ a: '3' }, 'a')).toEqual(['3']);
  });
  it('parses numbers', () => {
    expect(getNum({ a: '53' }, 'a')).toBe(53);
    expect(getNum({ a: 'nope' }, 'a')).toBeUndefined();
  });
});

describe('hasField', () => {
  it('detects presence regardless of value (FT_NONE null fields)', () => {
    expect(hasField({ tcp_tcp_analysis_retransmission: null }, 'tcp_tcp_analysis_retransmission')).toBe(true);
    expect(hasField({ x: '' }, 'x')).toBe(true);
    expect(hasField({}, 'tcp_tcp_analysis_retransmission')).toBe(false);
  });
});

describe('parseEpochMs', () => {
  it('parses numeric epoch seconds', () => {
    expect(parseEpochMs('1700000000')).toBe(1_700_000_000_000);
  });
  it('parses ISO-8601 with nanosecond precision', () => {
    expect(parseEpochMs('2023-11-14T22:13:20.000000000Z')).toBe(Date.parse('2023-11-14T22:13:20.000Z'));
    expect(parseEpochMs('2023-11-14T22:13:20.123456789Z')).toBe(Date.parse('2023-11-14T22:13:20.123Z'));
  });
  it('falls back to a finite value when undefined/garbage', () => {
    expect(Number.isFinite(parseEpochMs(undefined))).toBe(true);
    expect(Number.isFinite(parseEpochMs('not-a-time'))).toBe(true);
  });
});

describe('parseHexFlags', () => {
  it('parses hex and decimal flag representations', () => {
    expect(parseHexFlags('0x0002')).toBe(2);
    expect(parseHexFlags('2')).toBe(2);
    expect(parseHexFlags('18')).toBe(18); // ACK|SYN
    expect(parseHexFlags(undefined)).toBe(0);
  });
});
