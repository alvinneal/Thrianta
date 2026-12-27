import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, ReferenceArea, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { type Action, type Status, clock, count, day, number, statusOf, statuses, time } from "./data";
import { Swatch } from "./ui";

const order: Status[] = ["normal", "stopped", "failed", "asked"];
const steps = [10, 30, 60, 120, 300, 600, 1800, 3600, 10800, 21600, 43200, 86400, 604800];
type Slot = { t: number } & Record<Status, number>;

export function Legend({ list, picked, onPick }: { list: Action[]; picked?: string; onPick: (s: Status) => void }) {
  return (
    <div className="flex flex-wrap gap-1">
      {(["normal", "asked", "failed", "stopped"] as Status[]).map((s) => (
        <button key={s} type="button" title={statuses[s].about} aria-pressed={picked === s} onClick={() => onPick(s)}
          className={"flex h-8 items-center gap-2 rounded-md px-2.5 text-sm hover:bg-raised " + (picked === s ? "bg-raised font-medium" : "")}>
          <Swatch status={s} />{statuses[s].name}<span className="text-soft">{number(list.filter((a) => statusOf(a) === s).length)}</span>
        </button>
      ))}
    </div>
  );
}

// Actions over time. Dragging across it chooses a time.
export function Timeline({ list, from, to, onZoom, height = 240 }: { list: Action[]; from: number; to: number; onZoom: (from: number, to: number) => void; height?: number }) {
  const [drag, setDrag] = useState<[number, number] | null>(null);
  const span = Math.max(60, to - from);
  const step = steps.find((s) => span / s <= 60) ?? Math.ceil(span / 60 / 86400) * 86400;
  const slots = useMemo(() => {
    const zone = new Date(from * 1000).getTimezoneOffset() * 60;
    const first = Math.floor((from - zone) / step) * step + zone;
    const l: Slot[] = [];
    for (let t = first; t <= to; t += step) l.push({ t, normal: 0, asked: 0, failed: 0, stopped: 0 });
    for (const a of list) { const s = l[Math.floor((a.t - first) / step)]; if (s) s[statusOf(a)]++; }
    return l;
  }, [list, from, to, step]);
  const tick = (t: number) => (step >= 86400 ? day(t) : span > 86400 ? time(t) : clock(t));
  const end = () => { if (drag) { const [a, b] = [Math.min(...drag), Math.max(...drag)]; onZoom(a, b + step); } setDrag(null); };
  return (
    <div className="cursor-crosshair select-none" onMouseLeave={() => setDrag(null)}>
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={slots} barCategoryGap={1.5} margin={{ top: 8, right: 0, bottom: 0, left: 0 }}
          onMouseDown={(s) => { if (s?.activeLabel != null) setDrag([Number(s.activeLabel), Number(s.activeLabel)]); }}
          onMouseMove={(s) => { if (drag && s?.activeLabel != null) setDrag([drag[0], Number(s.activeLabel)]); }} onMouseUp={end}>
          <CartesianGrid vertical={false} stroke="var(--line)" />
          <XAxis dataKey="t" tickFormatter={tick} minTickGap={span > 86400 && step < 86400 ? 70 : 40} tick={{ fill: "var(--soft)", fontSize: 13 }} tickLine={false} axisLine={{ stroke: "var(--line)" }} />
          <YAxis allowDecimals={false} width={36} tick={{ fill: "var(--soft)", fontSize: 13 }} tickLine={false} axisLine={false} />
          <Tooltip cursor={{ fill: "var(--raised)" }} isAnimationActive={false} content={({ active, payload }) => {
            const s = payload?.[0]?.payload as Slot | undefined;
            if (!active || !s) return null;
            const all = order.reduce((n, k) => n + s[k], 0);
            return (
              <div className="rounded-md border border-line bg-panel px-3 py-2 text-sm shadow-lg">
                <p className="font-medium">{time(s.t)} to {clock(s.t + step)}</p>
                {all === 0 ? <p className="text-soft">No actions</p> : [...order].reverse().filter((k) => s[k]).map((k) => (
                  <p key={k} className="flex items-center gap-2"><Swatch status={k} />{statuses[k].name}<span className="ml-auto pl-4 font-medium">{s[k]}</span></p>
                ))}
              </div>
            );
          }} />
          {order.map((k) => <Bar key={k} dataKey={k} stackId="a" fill={statuses[k].color} isAnimationActive={false} />)}
          {drag && drag[0] !== drag[1] && <ReferenceArea x1={Math.min(...drag)} x2={Math.max(...drag)} fill="var(--text)" fillOpacity={0.12} />}
        </BarChart>
      </ResponsiveContainer>
      <p className="sr-only">{count(list.length, "action")} in this time. The activity page lists them.</p>
    </div>
  );
}

// Names with bars, the largest first. Each one is a filter.
export function Ranking({ list, onPick, picked, empty, max = 6 }: { list: { name: string; all: number; asked: number }[]; onPick: (name: string) => void; picked?: string; empty: string; max?: number }) {
  const [all, setAll] = useState(false);
  if (!list.length) return <p className="py-4 text-soft">{empty}</p>;
  const most = list[0].all;
  return (
    <>
      <ul className="-mx-2">
        {(all ? list : list.slice(0, max)).map((x) => (
          <li key={x.name}>
            <button type="button" aria-pressed={picked === x.name} onClick={() => onPick(x.name)} className={"block w-full rounded-md px-2 py-1.5 text-left hover:bg-raised " + (picked === x.name ? "bg-raised" : "")}>
              <span className="flex justify-between gap-4 text-sm"><span className="truncate font-medium">{x.name}</span><span>{x.asked > 0 && <span className="mr-3 text-asked-text">{number(x.asked)} asked</span>}{number(x.all)}</span></span>
              <span className="mt-1 flex h-1.5 gap-px">
                <span className="rounded-sm bg-normal" style={{ width: ((x.all - x.asked) / most) * 100 + "%" }} />
                {x.asked > 0 && <span className="min-w-1 rounded-sm bg-asked" style={{ width: (x.asked / most) * 100 + "%" }} />}
              </span>
            </button>
          </li>
        ))}
      </ul>
      {list.length > max && <button type="button" onClick={() => setAll(!all)} className="mt-2 text-sm font-medium text-link hover:underline">{all ? "Show fewer" : `Show all ${number(list.length)}`}</button>}
    </>
  );
}
