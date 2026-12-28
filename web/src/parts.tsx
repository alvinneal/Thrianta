import { Bot, FilePen, FileText, Globe, type LucideIcon, Plug, ShieldCheck, Terminal, Wrench } from "lucide-react";
import { Children, Fragment, type ReactNode } from "react";
import { type Action, type Status, statusOf, time } from "./data";
import { Badge } from "./ui";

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
