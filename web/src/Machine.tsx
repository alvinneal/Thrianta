import { FilePen, FileText, Globe, type LucideIcon, Minus, Plug, Plus, RotateCcw, ShieldCheck, Terminal, Wrench } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { type Action, type Data, type Status, count, number, statusOf, statuses, time } from "./data";
import { gate, onBoard, problemsOf, work } from "./machine-data";
import { type Board, type View, createView, limits, startAngle } from "./scene";
import { Swatch } from "./ui";

const kinds: Status[] = ["normal", "asked", "failed", "stopped"], bins = 14;
const icons: Record<string, LucideIcon> = { Commands: Terminal, "Reading files": FileText, "Changing files": FilePen, Web: Globe, "Connected servers": Plug, "Other tools": Wrench };

// What is under the pointer, in a few lines.
function Card({ id, data, actions }: { id: string; data: Data; actions: Action[] }) {
  const node = data.nodes.find((n) => n.id === id), list = id === gate ? actions : actions.filter((a) => (node ? a.agent === node.name : a.lane === id));
  const problems = node ? problemsOf(data, node).length : 0, users = node && data.links.filter(([, to]) => to === id).map(([from]) => data.nodes.find((n) => n.id === from)?.name).filter(Boolean).join(", ");
  return <>
    <p className="font-semibold break-words">{node?.name ?? id}</p>
    <p className="text-soft">{node ? `${node.kind}, ${node.on ? "running" : node.status}` : id === gate ? "Looks at each action before it runs" : "By all agents"}</p>
    {node && node.column > 0 ? <p className="mt-2">Used by {users || "nobody"}</p> : list.length ? <>
      <ul className="mt-2 grid gap-1">{kinds.map((k) => ({ k, n: list.filter((a) => statusOf(a) === k).length })).filter((x) => x.n).map(({ k, n }) => <li key={k} className="flex items-center gap-2"><Swatch status={k} /><span className="flex-1">{statuses[k].name}</span><span className="font-semibold">{number(n)}</span></li>)}</ul>
      <p className="mt-2 text-soft">Last action {time(list[0].t)}</p></> : <p className="mt-2 text-soft">No actions seen in this time</p>}
    {problems > 0 && <p className="mt-2 font-medium text-asked-text">{count(problems, "thing")} to check</p>}
  </>;
}

export default function Machine({ data, actions, from, to, chosen, onPick }: { data: Data; actions: Action[]; from: number; to: number; chosen: string; onPick: (id: string) => void }) {
  const canvas = useRef<HTMLCanvasElement>(null), view = useRef<View>(null), labels = useRef(new Map<string, HTMLElement>());
  const [angle, setAngle] = useState(startAngle), [failed, setFailed] = useState(false), [over, setOver] = useState(""), [near, setNear] = useState(1);
  const pick = useRef(onPick);
  pick.current = onPick;
  const agents = useMemo(() => onBoard(data, actions), [data, actions]);
  const board = useMemo((): Board => {
    const lanes = work.map((id) => { const l = actions.filter((a) => a.lane === id); return { id, parts: (["stopped", "normal", "failed", "asked"] as const).map((k) => l.filter((a) => statusOf(a) === k).length) }; });
    const links = agents.flatMap((n) => work.flatMap((lane) => { const c = actions.filter((a) => a.agent === n.name && a.lane === lane).length; return c ? [{ agent: n.id, lane, share: Math.ceil((c / Math.max(1, actions.length)) * 5) / 5 }] : []; }));
    const things = data.nodes.filter((n) => n.column > 0).map((n) => ({ id: n.id, kind: n.kind, on: n.on, agents: data.links.filter(([from, to]) => to === n.id && agents.some((a) => a.id === from)).map(([from]) => from) })).filter((t) => t.agents.length).slice(0, 7);
    const start = Math.max(from, actions.at(-1)?.t ?? from), wide = Math.max(1, to - start) / bins;
    return { lanes, links, things, agents: agents.map((n) => {
      const beat = Array<number>(bins).fill(0), mine = actions.filter((a) => a.agent === n.name), l = problemsOf(data, n);
      for (const a of mine) beat[Math.min(bins - 1, Math.max(0, Math.floor((a.t - start) / wide)))]++;
      const most = Math.max(1, ...beat);
      return { id: n.id, on: n.on, live: mine.some((a) => data.made - a.t < 180), alarm: l.some((p) => p.urgent) ? 2 : l.length ? 1 : 0, beat: beat.map((b) => b / most) };
    }) };
  }, [data, actions, agents, from, to]);

  useEffect(() => {
    try {
      view.current = createView(canvas.current!, labels.current, { pick: (id) => pick.current(id), turned: setAngle, over: setOver });
    } catch { // no 3D here: the panel beside it and the charts say the same
      setFailed(true);
      return;
    }
    return () => { view.current?.end(); view.current = null; };
  }, []);
  useEffect(() => view.current?.set(board, chosen), [board, chosen]);

  const label = (id: string) => (el: HTMLElement | null) => { if (el) labels.current.set(id, el); else labels.current.delete(id); };
  const closer = (z: number) => { const n = Math.max(1, Math.min(2.2, z)); setNear(n); view.current?.zoom(n); };
  const reset = () => { closer(1); setAngle(startAngle); view.current?.turn(startAngle); };
  const last = actions[0];
  const round = "grid size-9 place-items-center rounded-full border border-line bg-raised hover:border-soft disabled:opacity-45";
  const tag = "absolute top-0 left-0 flex flex-col items-center whitespace-nowrap text-center leading-tight ";
  return (
    <div className="relative size-full min-h-0 overflow-hidden">
      <canvas ref={canvas} aria-label="Your computer as a board: agents in front, and bars behind them for the work they did. The buttons on it choose one." role="img" className={"absolute inset-0 size-full cursor-grab touch-pan-y active:cursor-grabbing" + (failed ? " hidden" : "")} />
      {failed ? <div className="grid size-full content-center justify-center gap-2 p-6">{[...agents.map((n) => [n.id, n.name]), ...work.map((w) => [w, w])].map(([id, name]) => <button key={id} type="button" onClick={() => onPick(id)} className={"rounded-full px-4 py-1.5 " + (id === chosen ? "bg-text text-panel" : "bg-raised")}>{name}</button>)}</div> : <>
        {board.lanes.map((l) => (
          <button key={l.id} ref={label(l.id)} type="button" aria-pressed={l.id === chosen} onClick={() => onPick(l.id)} className={tag + "rounded-md px-1.5"}>
            {(() => { const Icon = icons[l.id]; return <span className="flex items-center gap-1.5 text-lg font-semibold"><Icon className="size-4 text-soft max-sm:hidden" aria-hidden />{number(l.parts.reduce((a, b) => a + b, 0))}</span>; })()}<span className={"text-sm " + (l.id === chosen ? "text-text" : "text-soft max-md:hidden")}>{l.id}</span>
          </button>))}
        {agents.map((n) => (
          <button key={n.id} ref={label(n.id)} type="button" aria-pressed={n.id === chosen} onClick={() => onPick(n.id)}
            className={tag + "rounded-full border px-3 py-1 text-sm font-medium shadow-lg " + (n.id === chosen ? "z-10 border-transparent bg-text text-panel" : "border-line bg-raised text-soft hover:text-text max-md:hidden")}>
            <span className="max-w-32 truncate">{n.name}</span>
          </button>))}
        {board.things.map((t) => (
          <button key={t.id} ref={label(t.id)} type="button" aria-pressed={t.id === chosen} onClick={() => onPick(t.id)} className={tag + "rounded-full px-2.5 py-0.5 text-sm " + (t.id === chosen ? "z-10 bg-text font-medium text-panel" : "bg-panel/75 text-soft hover:text-text max-md:hidden")}>
            <span className="max-w-36 truncate">{data.nodes.find((n) => n.id === t.id)?.name}</span>
          </button>))}
        <button ref={label(gate)} type="button" aria-pressed={chosen === gate} onClick={() => onPick(gate)} className={tag + "rounded-full px-2.5 py-0.5 text-sm font-medium max-md:hidden " + (chosen === gate ? "z-10 bg-text text-panel" : "bg-raised hover:text-text")}>
          <span className="flex items-center gap-1.5"><ShieldCheck className="size-4 text-accent" aria-hidden />Thrianta</span>
        </button>
        {over && <div ref={label("card")} aria-hidden className="surface pointer-events-none absolute top-0 left-0 z-20 w-60 rounded-2xl px-4 py-3 text-sm shadow-2xl"><Card id={over} data={data} actions={actions} /></div>}
        <div className="absolute top-5 right-5 z-10 flex gap-1.5">
          <button type="button" aria-label="Zoom in" title="Zoom in" disabled={near >= 2.2} onClick={() => closer(near + 0.4)} className={round}><Plus className="size-4" aria-hidden /></button>
          <button type="button" aria-label="Zoom out" title="Zoom out" disabled={near <= 1} onClick={() => closer(near - 0.4)} className={round}><Minus className="size-4" aria-hidden /></button>
          <button type="button" aria-label="Back to the first view" title="Back to the first view" onClick={reset} className={round}><RotateCcw className="size-4" aria-hidden /></button>
        </div>
        {last && <p className="absolute bottom-4 left-6 max-w-56 text-sm text-soft max-lg:hidden"><span className="block truncate font-medium text-text">{last.did}</span>{last.agent}, {time(last.t)}</p>}
        <label className="absolute inset-x-0 bottom-3 mx-auto flex w-52 flex-col items-center gap-1 text-sm text-soft">
          <input type="range" className="turn w-full" min={limits[0]} max={limits[1]} step={0.01} value={angle} onChange={(e) => { const a = Number(e.target.value); setAngle(a); view.current?.turn(a); }} />
          <span>Drag to turn, click to choose</span>
        </label>
      </>}
      {data.nodes.filter((n) => n.column === 0).length > agents.length && <span className="absolute right-6 bottom-4 text-sm text-soft max-md:hidden">{count(data.nodes.filter((n) => n.column === 0).length - agents.length, "more program")} on “Agents”</span>}
    </div>
  );
}
