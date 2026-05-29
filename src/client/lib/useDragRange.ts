import { useCallback, useEffect, useRef, useState } from 'react';

export interface DragState {
  startX: number;
  curX: number;
}

/**
 * SVG 上での横方向ドラッグ範囲選択。mousemove/mouseup を window に張るため、
 * SVG の外で離しても確定でき、SVG 端を越えてもドラッグが中断されない。
 *
 * @param svgRef   座標基準の SVG 要素
 * @param min/max  ドラッグ可能な X 範囲（SVG ローカル座標）
 * @param onCommit ドラッグ確定時 (4px 以上) に [x0, x1] で呼ばれる
 */
export function useDragRange(
  svgRef: React.RefObject<SVGSVGElement>,
  min: number,
  max: number,
  onCommit: (x0: number, x1: number) => void,
): { drag: DragState | null; onMouseDown: (e: React.MouseEvent) => void } {
  const [drag, setDrag] = useState<DragState | null>(null);
  const dragRef = useRef<DragState | null>(null);
  const boundsRef = useRef({ min, max });
  boundsRef.current = { min, max };
  const commitRef = useRef(onCommit);
  commitRef.current = onCommit;

  const onMouseDown = useCallback(
    (e: React.MouseEvent) => {
      if (e.button !== 0) return;
      const rect = svgRef.current?.getBoundingClientRect();
      const x = e.clientX - (rect ? rect.left : 0);
      const { min: lo, max: hi } = boundsRef.current;
      if (x < lo || x > hi) return;
      const init = { startX: x, curX: x };
      dragRef.current = init;
      setDrag(init);
    },
    [svgRef],
  );

  useEffect(() => {
    const localX = (clientX: number): number => {
      const rect = svgRef.current?.getBoundingClientRect();
      const x = clientX - (rect ? rect.left : 0);
      const { min: lo, max: hi } = boundsRef.current;
      return Math.min(Math.max(x, lo), hi);
    };
    const onMove = (e: MouseEvent): void => {
      if (!dragRef.current) return;
      const next = { startX: dragRef.current.startX, curX: localX(e.clientX) };
      dragRef.current = next;
      setDrag(next);
    };
    const onUp = (): void => {
      const d = dragRef.current;
      dragRef.current = null;
      if (!d) return;
      setDrag(null);
      const [a, b] = d.startX < d.curX ? [d.startX, d.curX] : [d.curX, d.startX];
      if (Math.abs(b - a) >= 4) commitRef.current(a, b);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    return () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
  }, [svgRef]);

  return { drag, onMouseDown };
}
