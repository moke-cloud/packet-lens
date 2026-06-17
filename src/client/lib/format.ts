export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '-';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = bytes / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v >= 10 ? 0 : 1)} ${units[i]}`;
}

export function formatBitsPerSec(bytes: number, seconds: number): string {
  if (seconds <= 0) return '-';
  const bps = (bytes * 8) / seconds;
  if (bps < 1000) return `${bps.toFixed(0)} bps`;
  const units = ['kbps', 'Mbps', 'Gbps'];
  let v = bps / 1000;
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  return `${v.toFixed(v >= 10 ? 0 : 1)} ${units[i]}`;
}

export function formatRelativeMs(tsMs: number, baseMs: number): string {
  const delta = tsMs - baseMs;
  if (delta < 1000) return `${delta.toFixed(1)} ms`;
  return `${(delta / 1000).toFixed(3)} s`;
}

export function formatTime(tsMs: number): string {
  const d = new Date(tsMs);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  const ms = String(d.getMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms.toFixed(0)} ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(2)} s`;
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}m ${s}s`;
}

export function hostnameOrIp(
  ip: string,
  ipToHost: ReadonlyMap<string, string>,
): string {
  return ipToHost.get(ip) ?? ip;
}
