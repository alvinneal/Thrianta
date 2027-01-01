import { useEffect, useMemo, useRef, useState } from "react";
import type { Action, Data, Node } from "./data";
import { problemsOf } from "./machine-data";
import { Card } from "./parts";
import { createView, headings, type Reach as Picture, startAngle, type View } from "./reach-scene";
import { Turn } from "./turn";

export default function Reach({ data, nodes, actions, chosen, onPick }: { data: Data; nodes: Node[]; actions: Action[]; chosen: string; onPick: (id: string) => void }) {
  const canvas = useRef<HTMLCanvasElement>(null), view = useRef<View>(null), labels = useRef(new Map<string, HTMLElement>());
  const [angle, setAngle] = useState(startAngle), [over, setOver] = useState(""), [failed, setFailed] = useState(false);
  const pick = useRef(onPick);
  pick.current = onPick;
  const picture = useMemo((): Picture => ({ links: data.links, nodes: nodes.map((n) => { const l = problemsOf(data, n); return { id: n.id, column: n.column, kind: n.kind, on: n.on, alarm: l.some((p) => p.urgent) ? 2 : l.length ? 1 : 0 }; }) }), [data, nodes]);
  const rows = Math.max(...[0, 1, 2].map((c) => nodes.filter((n) => n.column === c).length));
  useEffect(() => {
    try {
      view.current = createView(canvas.current!, labels.current, { pick: (id) => pick.current(id), turned: setAngle, over: setOver }, rows);
    } catch { // no 3D here: the list below says the same
      setFailed(true);
      return;
    }
    return () => { view.current?.end(); view.current = null; };
  }, [rows]);
  useEffect(() => view.current?.set(picture, chosen), [picture, chosen, rows]);
  useEffect(() => view.current?.redraw(), [over]);
  const label = (id: string) => (el: HTMLElement | null) => { if (el) labels.current.set(id, el); else labels.current.delete(id); };
  if (failed) return <p className="grid size-full place-items-center px-6 text-center text-soft">This browser cannot show the 3D picture. The list below says the same.</p>;
  return (
    <div className="absolute inset-0">
      <canvas ref={canvas} role="img" aria-label="Programs, and arcs to the servers, keys and services that they can use. The list below says the same." className="absolute inset-0 size-full cursor-grab touch-pan-y active:cursor-grabbing" />
      {nodes.map((n) => (
        <button key={n.id} ref={label(n.id)} data-side={n.column ? "right" : "left"} type="button" aria-pressed={n.id === chosen} title={n.name} onClick={() => onPick(n.id)}
          className={"absolute top-0 left-0 rounded-full px-2.5 py-0.5 text-sm max-sm:hidden " + (n.id === chosen ? "z-10 bg-text font-medium text-panel" : "bg-panel/70 text-soft hover:text-text")}><span className="block max-w-36 truncate">{n.name}</span></button>))}
      {headings.map((h, i) => <span key={h} ref={label("h" + i)} data-side="below" aria-hidden className="pointer-events-none absolute top-0 left-0 text-sm font-medium whitespace-nowrap max-sm:hidden">{h}</span>)}
      {over && <div ref={label("card")} aria-hidden className="surface pointer-events-none absolute top-0 left-0 z-20 w-60 rounded-2xl px-4 py-3 text-sm shadow-2xl"><Card id={over} data={data} actions={actions} /></div>}
      <div className="absolute inset-x-0 bottom-3"><Turn angle={angle} first={startAngle} onTurn={(a) => { setAngle(a); view.current?.turn(a); }} /></div>
    </div>
  );
}
