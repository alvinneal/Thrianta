import { RotateCcw } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { type Action, clock, day, number, type Status, statusOf, statuses, time } from "./data";
import { work } from "./machine-data";
import { limits } from "./stage";
import { createView, type Ground, startAngle, type View } from "./terrain-scene";
import { Swatch } from "./ui";

const bins = 32, order = ["stopped", "normal", "failed", "asked"] as const, marks = 6;

export default function Terrain({ list, from, to, kind, onKind, onCell, onFail }: { list: Action[]; from: number; to: number; kind: string; onKind: (lane: string) => void; onCell: (lane: string, from: number, to: number) => void; onFail: () => void }) {
  const canvas = useRef<HTMLCanvasElement>(null), view = useRef<View>(null), labels = useRef(new Map<string, HTMLElement>());
  const [angle, setAngle] = useState(startAngle), [over, setOver] = useState("");
  const wide = Math.max(1, to - from) / bins, span = to - from;
  // While agents work, "to" moves with each action. The blocks move along only then.
  const cells = useMemo(() => {
    const l = new Map<string, Action[]>();
    for (const a of list) { const i = work.indexOf(a.lane), id = (i < 0 ? work.length - 1 : i) + "|" + Math.min(bins - 1, Math.max(0, Math.floor((a.t - from) / wide))); l.set(id, [...(l.get(id) ?? []), a]); }
    return l;
  }, [list, from, wide]);
  const ground = useMemo((): Ground => ({
    lanes: work, bins, marks: Array.from({ length: marks }, (_, i) => ({ id: "t" + i, at: i / (marks - 1) })),
    cells: [...cells].map(([id, l]) => ({ id, lane: Number(id.split("|")[0]), bin: Number(id.split("|")[1]), parts: order.map((s) => l.filter((a) => statusOf(a) === s).length) })),
  }), [cells]);

  const pick = (id: string) => {
    if (!id.includes("|")) return onKind(id);
    const [lane, bin] = id.split("|").map(Number);
    onCell(work[lane], from + bin * wide, from + (bin + 1) * wide);
  };
  const act = useRef({ pick, onFail });
  act.current = { pick, onFail };
  useEffect(() => {
    try {
      view.current = createView(canvas.current!, labels.current, { pick: (id) => act.current.pick(id), turned: setAngle, over: setOver });
    } catch {
      act.current.onFail(); // no 3D here: the flat chart says the same
      return;
    }
    return () => { view.current?.end(); view.current = null; };
  }, []);
  useEffect(() => view.current?.set(ground, kind), [ground, kind]);
  useEffect(() => view.current?.redraw(), [over]); // the card is there only now, so give it its place

  const label = (id: string) => (el: HTMLElement | null) => { if (el) labels.current.set(id, el); else labels.current.delete(id); };
  const at = over.includes("|") ? cells.get(over) : undefined, start = from + Number(over.split("|")[1]) * wide;
  return (
    <div className="relative h-[28rem] overflow-hidden">
      <canvas ref={canvas} role="img" aria-label="Actions as blocks: time from left to right, a kind of work in each row. The flat chart and the list say the same." className="absolute inset-0 size-full cursor-grab touch-pan-y active:cursor-grabbing" />
      {work.map((w) => (
        <button key={w} ref={label(w)} data-side="left" type="button" aria-pressed={w === kind} onClick={() => onKind(w)} className={"absolute top-0 left-0 rounded-full px-2.5 py-0.5 text-sm whitespace-nowrap " + (w === kind ? "bg-text font-medium text-panel" : "text-soft hover:text-text")}>{w}</button>))}
      {ground.marks.map((k) => <span key={k.id} ref={label(k.id)} data-side="below" aria-hidden className="pointer-events-none absolute top-0 left-0 text-sm whitespace-nowrap text-soft">{(span > 6 * 86400 ? day : span > 86400 ? time : clock)(from + k.at * span)}</span>)}
      {at && <div ref={label("card")} aria-hidden className="surface pointer-events-none absolute top-0 left-0 z-20 w-60 rounded-2xl px-4 py-3 text-sm shadow-2xl">
        <p className="font-semibold">{work[Number(over.split("|")[0])]}</p><p className="text-soft">{time(start)} to {clock(start + wide)}</p>
        <ul className="mt-2 grid gap-1">{(["normal", "asked", "failed", "stopped"] as Status[]).map((s) => ({ s, n: at.filter((a) => statusOf(a) === s).length })).filter((x) => x.n).map(({ s, n }) => <li key={s} className="flex items-center gap-2"><Swatch status={s} /><span className="flex-1">{statuses[s].name}</span><span className="font-semibold">{number(n)}</span></li>)}</ul>
        <p className="mt-2 text-soft">Click to look closer</p>
      </div>}
      <div className="absolute inset-x-0 bottom-0 mx-auto flex w-64 items-center gap-2">
        <input type="range" aria-label="Turn the picture" className="turn min-w-0 flex-1" min={limits[0]} max={limits[1]} step={0.01} value={angle} onChange={(e) => { const a = Number(e.target.value); setAngle(a); view.current?.turn(a); }} />
        <button type="button" aria-label="Back to the first view" title="Back to the first view" onClick={() => { setAngle(startAngle); view.current?.turn(startAngle); }} className="grid size-8 place-items-center rounded-full text-soft hover:bg-raised hover:text-text"><RotateCcw className="size-4" aria-hidden /></button>
      </div>
    </div>
  );
}
