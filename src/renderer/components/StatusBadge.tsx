import type { ConnectionStatus } from '@shared/types';

interface Props {
  status: ConnectionStatus;
}

const LABELS: Record<ConnectionStatus, { text: string; cls: string }> = {
  ok: { text: '正常', cls: 'badge--ok' },
  retx: { text: '再送あり', cls: 'badge--warn' },
  reset: { text: 'RST/Alert', cls: 'badge--err' },
  syn_only: { text: 'SYNのみ', cls: 'badge--err' },
  unidir: { text: '片方向', cls: 'badge--muted' },
};

export function StatusBadge({ status }: Props): JSX.Element {
  const { text, cls } = LABELS[status];
  return <span className={`badge ${cls}`}>{text}</span>;
}
