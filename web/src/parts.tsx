import { Bot, FilePen, FileText, Globe, type LucideIcon, Plug, ShieldCheck, Terminal, Wrench } from "lucide-react";
import { Children, Fragment, type ReactNode } from "react";
import { type Action, type Data, type Status, count, number, statusOf, statuses, time } from "./data";
import { gate, problemsOf } from "./machine-data";
import { Badge, Swatch } from "./ui";

export const laneIcons: Record<string, LucideIcon> = { Commands: Terminal, "Reading files": FileText, "Changing files": FilePen, Web: Globe, "Connected servers": Plug, "Other tools": Wrench };
const tones: Record<Status, string> = { normal: "bg-raised text-soft", stopped: "bg-raised text-soft", asked: "bg-asked-wash text-asked-text", failed: "bg-failed-wash text-failed-text" };

export function ActionRow({ a, onClick, open }: { a: Action; onClick: () => void; open?: boolean }) {
  const Icon = laneIcons[a.lane] ?? Wrench, s = statusOf(a);
  return (
    <button type="button" onClick={onClick} aria-current={open || undefined} className={"flex w-full items-center gap-4 border-t border-line px-6 py-2.5 text-left hover:bg-raised " + (open ? "bg-raised" : "")}>
      <span className={"grid size-9 shrink-0 place-items-center rounded-full " + tones[s]}><Icon className="size-4" aria-hidden /></span>
      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-center gap-x-3"><span className="font-medium">{a.did}</span><span className="text-sm text-soft">{time(a.t)}</span></span>
        <span className="block truncate font-mono text-sm text-soft">{a.why[0] ? <span className="font-sans text-asked-text">{a.why[0]}</span> : a.with}</span>
      </span>
      {s !== "normal" && <span className="max-sm:hidden"><Badge status={s}>{a.marked && a.outcome === "Ran" ? "Ran, with a warning" : a.outcome}</Badge></span>}
    </button>
  );
}

// ---- What went where, as small blocks

export function Plate({ icon: Icon, name, about, look = "" }: { icon: LucideIcon; name: string; about: ReactNode; look?: string }) {
  return (
    <li className="flex w-36 min-w-0 flex-col items-center text-center">
      <span className="plate" aria-hidden><span className="plate-foot" /><span className={"plate-top " + look}><Icon className="size-8" strokeWidth={1.75} /></span></span>
      <span className="mt-1 line-clamp-2 max-w-full font-semibold break-words">{name}</span>
      <span className="mt-1 max-w-full text-sm break-words text-soft [&>span]:whitespace-normal">{about}</span>
    </li>
  );
}

export function Way({ children }: { children: ReactNode }) {
  return (
    <ol aria-label="What went where" className="flex items-start justify-center gap-1 rounded-2xl bg-raised/60 px-4 pt-6 pb-5">
      {Children.toArray(children).map((s, i) => <Fragment key={i}>{i > 0 && <li aria-hidden className="mt-14 h-0.5 max-w-24 min-w-3 flex-1 rounded bg-accent" />}{s}</Fragment>)}
    </ol>
  );
}

export function ActionPath({ a, urgent }: { a: Action; urgent?: boolean }) {
  const ran = a.outcome.startsWith("Ran"), s = statusOf(a);
  return (
    <Way>
      <Plate icon={Bot} name={a.agent} about={a.folder ? "in " + a.folder : "Agent"} />
      <Plate icon={ShieldCheck} look="text-accent" name="Thrianta" about={a.marked ? "stepped in" : "saw nothing risky"} />
      <Plate icon={a.sites.length ? Globe : laneIcons[a.lane] ?? Wrench} look={ran && urgent ? "text-failed" : ran && a.marked ? "text-asked" : ""} name={a.sites[0] ?? a.programs[0] ?? a.lane} about={<Badge status={s}>{a.outcome}</Badge>} />
    </Way>
  );
}

// ---- What an agent did, in short

const kinds: Status[] = ["normal", "asked", "failed", "stopped"];

// What became of the actions, as a dial. The parts are buttons beside it.
export function Dial({ list, onPick }: { list: Action[]; onPick: (s: Status) => void }) {
  const n = kinds.map((k) => list.filter((a) => statusOf(a) === k).length), r = 52, ticks = 60;
  const ends = n.map((_, i) => n.slice(0, i + 1).reduce((a, b) => a + b, 0) / Math.max(1, list.length));
  const kindAt = (f: number) => kinds[ends.findIndex((e) => f < e)] ?? "stopped";
  return (
    <div className="flex items-center gap-5">
      <svg viewBox="0 0 132 132" className="size-32 shrink-0" role="img" aria-label={kinds.map((k, i) => `${statuses[k].name}: ${n[i]}`).join(", ")}>
        {Array.from({ length: ticks }, (_, i) => { const w = (i / ticks) * 2 * Math.PI - Math.PI / 2, c = Math.cos(w), s = Math.sin(w); return <line key={i} x1={66 + c * r} y1={66 + s * r} x2={66 + c * (r + 11)} y2={66 + s * (r + 11)} strokeWidth={3.4} strokeLinecap="round" stroke={list.length ? statuses[kindAt((i + 0.5) / ticks)].color : "var(--line)"} />; })}
        <text x={66} y={68} textAnchor="middle" className="fill-text text-[26px] font-semibold tracking-tight">{number(list.length)}</text>
        <text x={66} y={85} textAnchor="middle" className="fill-soft text-[12px]">{list.length === 1 ? "action" : "actions"}</text>
      </svg>
      <ul className="min-w-0 flex-1">{kinds.map((k, i) => (
        <li key={k}><button type="button" onClick={() => onPick(k)} title={statuses[k].about} className="-mx-2 flex w-[calc(100%+1rem)] items-center gap-2 rounded-lg px-2 py-1 text-left text-sm hover:bg-raised"><Swatch status={k} /><span className="min-w-0 flex-1">{statuses[k].name}</span><span className="font-semibold">{number(n[i])}</span></button></li>))}
      </ul>
    </div>
  );
}

// What is under the pointer, in a few lines.
export function Card({ id, data, actions }: { id: string; data: Data; actions: Action[] }) {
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
