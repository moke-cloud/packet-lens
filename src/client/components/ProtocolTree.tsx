import { useState } from 'react';
import type { ProtocolNode } from '@shared/types';

interface Props {
  tree: ProtocolNode[];
}

export function ProtocolTree({ tree }: Props): JSX.Element {
  if (tree.length === 0) {
    return <div className="ptree__empty">詳細データはありません</div>;
  }
  return (
    <div className="ptree">
      {tree.map((node, i) => (
        <Node key={i} node={node} depth={0} defaultOpen={true} />
      ))}
    </div>
  );
}

function Node({
  node,
  depth,
  defaultOpen,
}: {
  node: ProtocolNode;
  depth: number;
  defaultOpen: boolean;
}): JSX.Element {
  const hasChildren = node.children.length > 0;
  const [open, setOpen] = useState(defaultOpen);

  return (
    <div className="ptree__node" style={{ paddingLeft: depth * 12 }}>
      <div
        className="ptree__row"
        onClick={hasChildren ? () => setOpen((v) => !v) : undefined}
        style={hasChildren ? { cursor: 'pointer' } : undefined}
      >
        <span className="ptree__caret">{hasChildren ? (open ? '▾' : '▸') : ' '}</span>
        <span className="ptree__name">{node.name}</span>
      </div>
      {open &&
        node.children.map((c, i) => (
          <Node key={i} node={c} depth={depth + 1} defaultOpen={depth < 1} />
        ))}
    </div>
  );
}
