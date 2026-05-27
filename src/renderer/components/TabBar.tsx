import type { ViewKey } from '../stores/pcap';

interface Tab {
  key: ViewKey;
  label: string;
}

const TABS: Tab[] = [
  { key: 'endpoints', label: '宛先一覧' },
  { key: 'timeline', label: 'タイムライン' },
  { key: 'throughput', label: '送受信量' },
  { key: 'packets', label: 'パケット' },
  { key: 'errors', label: 'エラー' },
];

interface Props {
  active: ViewKey;
  onChange: (key: ViewKey) => void;
  errorCount: number;
}

export function TabBar({ active, onChange, errorCount }: Props): JSX.Element {
  return (
    <div className="tabbar">
      {TABS.map((t) => {
        const isActive = t.key === active;
        return (
          <button
            key={t.key}
            type="button"
            className={`tabbar__tab${isActive ? ' tabbar__tab--active' : ''}`}
            onClick={() => onChange(t.key)}
          >
            <span>{t.label}</span>
            {t.key === 'errors' && errorCount > 0 && (
              <span className="tabbar__badge">{errorCount}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}
