import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { createView, startAngle, type View } from "./shelf-scene";
import { lines, type Shelves } from "./shelf-data";
import { Turn } from "./turn";

export default function Shelf({ shelves, chosen, onPick, about, card }: { shelves: Shelves; chosen: string; onPick: (id: string) => void; about: string; card: (id: string) => ReactNode }) {
  const canvas = useRef<HTMLCanvasElement>(null), view = useRef<View>(null), labels = useRef(new Map<string, HTMLElement>());
  const [angle, setAngle] = useState(startAngle), [over, setOver] = useState(""), [failed, setFailed] = useState(false);
  const pick = useRef(onPick);
  pick.current = onPick;
  const { full, across } = shelves, rows = useMemo(() => shelves.groups.reduce((n, g) => n + lines(shelves.items.filter((t) => t.group === g.id).length, across), 0), [shelves]);
  useEffect(() => {
    try {
      view.current = createView(canvas.current!, labels.current, { pick: (id) => pick.current(id), turned: setAngle, over: setOver }, rows, across, full);
      setAngle(startAngle);
    } catch { // no 3D here: the list below says the same
      setFailed(true);
      return;
    }
    return () => { view.current?.end(); view.current = null; };
  }, [rows, across, full]);
  useEffect(() => view.current?.set(shelves, chosen), [shelves, chosen, rows, across, full]);
  useEffect(() => view.current?.redraw(), [over]);
  const label = (id: string) => (el: HTMLElement | null) => { if (el) labels.current.set(id, el); else labels.current.delete(id); };
  const look = (id: string) => "absolute top-0 left-0 rounded-full px-2 py-px text-sm max-sm:hidden " + (id === chosen ? "z-10 bg-text font-medium text-panel" : "bg-panel/70 text-soft hover:text-text");
  if (failed) return <p className="grid size-full place-items-center px-6 text-center text-soft">This browser cannot show the 3D picture. The list below says the same.</p>;
  return (
    <div className="absolute inset-0">
      <canvas ref={canvas} role="img" aria-label={about + " The list below says the same."} className="absolute inset-0 size-full cursor-grab touch-pan-y active:cursor-grabbing" />
      {shelves.groups.map((g) => g.pick
        ? <button key={g.id} ref={label(g.id)} data-side="left" type="button" aria-pressed={g.id === chosen} title={g.name} onClick={() => onPick(g.id)} className={look(g.id)}><span className="block max-w-28 truncate font-medium">{g.name}</span></button>
        : <span key={g.id} ref={label(g.id)} data-side="left" title={g.name} className="absolute top-0 left-0 max-w-28 truncate text-sm font-medium max-sm:hidden">{g.name}</span>)}
      {shelves.items.filter((t) => !full || t.id === chosen).map((t) => <button key={t.id} ref={label(t.id)} data-side="below" type="button" aria-pressed={t.id === chosen} title={t.name} onClick={() => onPick(t.id)} className={look(t.id)}><span className={"block truncate " + (full ? "max-w-48" : "max-w-20 2xl:max-w-28")}>{t.name}</span></button>)}
      {over && <div ref={label("card")} aria-hidden className="surface pointer-events-none absolute top-0 left-0 z-20 w-60 rounded-2xl px-4 py-3 text-sm shadow-2xl">{card(over)}</div>}
      <div className="absolute inset-x-0 bottom-3"><Turn angle={angle} first={startAngle} onTurn={(a) => { setAngle(a); view.current?.turn(a); }} /></div>
    </div>
  );
}
