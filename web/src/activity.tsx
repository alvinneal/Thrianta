import { X } from "lucide-react";
import { lazy, Suspense, useState } from "react";
import { Ranking, Timeline } from "./charts";
import { type Action, type Status, clock, count, day, exact, number, statusOf, statuses, time, top } from "./data";
import type { Props } from "./pages";
import { ActionPath, ActionRow } from "./parts";
import { Button, Code, Empty, Facts, Heading, Panel, Select, Swatch } from "./ui";

const Terrain = lazy(() => import("./Terrain"));

const filters: [key: string, name: string, of: (a: Action) => string[]][] = [
  ["status", "Result", (a) => [statusOf(a)]], ["kind", "Kind", (a) => [a.lane]], ["program", "Program", (a) => a.programs],
  ["folder", "Folder", (a) => (a.folder ? [a.folder] : [])], ["site", "Web address", (a) => a.sites], ["session", "Session", (a) => [a.session]],
];

export function ActivityPage({ data, actions, from, to, params, go, onZoom, controls }: Props) {
  const [rows, setRows] = useState(50), [flat, setFlat] = useState(() => innerWidth < 768), [no3D, setNo3D] = useState(false);
  const words = (params.q ?? "").toLowerCase().split(/\s+/).filter(Boolean);
  const passes = (a: Action, but?: string) => filters.every(([k, , of]) => k === but || !params[k] || of(a).includes(params[k]!)) && words.every((w) => [a.action, a.did, a.folder, a.agent, a.outcome, ...a.why].join(" ").toLowerCase().includes(w));
  const list = actions.filter((a) => passes(a)), any = actions.filter((a) => passes(a, "status"));
  const session = (s: string) => { const l = data.actions.filter((a) => a.session === s); return l.length ? "Started " + time(l[l.length - 1].t) : s; };
  const pick = (k: string, v: string) => go(undefined, { [k]: params[k] === v ? "" : v });
  const options = (k: string, of: (a: Action) => string[]): [string, string][] => {
    const name = (v: string) => (k === "session" ? session(v) : v), l = top(actions.filter((a) => passes(a, k)), of).slice(0, 100).map((x): [string, string] => [x.name, name(x.name) + " (" + number(x.all) + ")"]);
    if (params[k] && !l.some(([v]) => v === params[k])) l.unshift([params[k]!, name(params[k]!)]);
    return l;
  };
  const open = data.actions.find((a) => String(a.id) === params.action);
  const show = (a: Action) => go(undefined, { action: String(a.id) });
  const hour = (a: Action) => day(a.t) + ", " + clock(a.t).slice(0, 2) + ":00";
  const hours = new Map<string, number>();
  for (const a of list) hours.set(hour(a), (hours.get(hour(a)) ?? 0) + 1);
  const segment = "flex h-9 items-center gap-2 rounded-full px-4 text-sm font-medium whitespace-nowrap ";
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-x-8"><Heading title="Activity" about="Everything that your agents did, the newest first. Click an action for its details." /><div className="mb-6 flex flex-wrap gap-2.5">{controls}</div></div>
      <div className="mb-5 flex flex-wrap items-center gap-2.5">
        <div className="w-full"><div role="group" aria-label="Result" className="surface inline-flex max-w-full gap-1 overflow-x-auto rounded-full p-1">
          {([["", "All"], ...(["normal", "asked", "failed", "stopped"] as Status[]).map((s) => [s, statuses[s].name])] as [Status | "", string][]).map(([s, name]) => { const on = (params.status ?? "") === s; return (
            <button key={s} type="button" aria-pressed={on} title={s ? statuses[s].about : undefined} onClick={() => go(undefined, { status: s })} className={segment + (on ? "bg-text text-panel" : "text-soft hover:text-text")}>
              {s && <Swatch status={s} />}{name}<span className={"min-w-6 rounded-full px-1.5 text-center leading-5 " + (on ? "bg-panel/20" : "bg-raised")}>{number(s ? any.filter((a) => statusOf(a) === s).length : any.length)}</span>
            </button>); })}
        </div></div>
        {filters.slice(1).map(([k, title, of]) => { const l = options(k, of); return l.length > 0 && <Select key={k} label={title} value={params[k] ?? ""} onChange={(v) => go(undefined, { [k]: v })} options={[["", title + ": all"], ...l]} />; })}
        {(filters.some(([k]) => params[k]) || words.length > 0) && <Button onClick={() => go("activity", { from: "", to: "" })}>Clear filters</Button>}
      </div>
      <Panel title={count(list.length, "action") + (list.length !== data.actions.length ? " of " + number(data.actions.length) : "")}
        about={flat || no3D ? "Drag across the chart to zoom in." : "Time goes from left to right, and the height is how much was done. Click a block to look closer, or drag to turn."}
        side={!no3D && <div role="group" aria-label="Picture" className="flex rounded-full bg-raised p-0.5 max-md:hidden">{[false, true].map((f) => <button key={String(f)} type="button" aria-pressed={flat === f} onClick={() => setFlat(f)} className={"h-8 rounded-full px-3.5 text-sm font-medium " + (flat === f ? "bg-text text-panel" : "text-soft hover:text-text")}>{f ? "Flat" : "3D"}</button>)}</div>}>
        {flat || no3D ? <Timeline list={list} from={from} to={to} onZoom={onZoom} height={220} />
          : <Suspense fallback={<p className="grid h-[28rem] place-items-center text-soft">Building the picture</p>}><Terrain list={list} from={from} to={to} kind={params.kind ?? ""} onKind={(k) => pick("kind", k)} onFail={() => setNo3D(true)}
              onCell={(kind, a, b) => go(undefined, { kind, from: String(Math.floor(a)), to: String(Math.max(Math.ceil(b), Math.floor(a) + 60)) })} /></Suspense>}
      </Panel>
      <div className="mt-5 grid items-start gap-5 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <section aria-label="Actions" className="surface min-w-0 overflow-hidden rounded-3xl">
          {list.slice(0, rows).map((a, i) => { const h = hour(a), first = !i || hour(list[i - 1]) !== h; return (
            <div key={a.id}>{first && <h2 className={"flex justify-between bg-raised/50 px-6 py-2 text-sm font-medium " + (i ? "border-t border-line" : "")}>{h}<span className="font-normal text-soft">{count(hours.get(h)!, "action")}</span></h2>}
              <ActionRow a={a} open={a === open} onClick={() => show(a)} /></div>); })}
          {!list.length && <Empty>{data.actions.length ? "No action matches. Clear a filter, or choose a longer time." : "No agent is recorded yet. Run “thrianta hook --settings” and follow the steps."}</Empty>}
          {(list.length > rows || data.older > 0) && (
            <div className="flex flex-wrap items-center gap-4 border-t border-line px-6 py-3 text-sm text-soft">
              {list.length > rows && <Button onClick={() => setRows(rows + 200)}>Show more</Button>}
              {data.older > 0 && <span>{count(data.older, "older action is", "older actions are")} not here. See them with: thrianta actions --all --json</span>}
            </div>
          )}
        </section>
        {open ? <Detail a={open} {...{ data, go, list, show, session }} /> : (
          <div className="grid min-w-0 gap-5 xl:sticky xl:top-5">
            {([["program", "Most used programs"], ["folder", "Where agents worked"], ["site", "Web addresses"]] as const).map(([k, title]) => { const l = top(actions.filter((a) => passes(a, k)), filters.find(([x]) => x === k)![2]); return l.length > 0 && (
              <Panel key={k} title={title} about="Click one to see only its actions."><Ranking max={4} list={l} picked={params[k]} onPick={(v) => pick(k, v)} empty="None." /></Panel>); })}
          </div>)}
      </div>
    </>
  );
}

// Beside the list, or over the page if there is no room for that.
function Detail({ a, data, go, list, show, session }: Pick<Props, "data" | "go"> & { a: Action; list: Action[]; show: (a: Action) => void; session: (s: string) => string }) {
  const i = list.indexOf(a), same = data.actions.filter((x) => x.session === a.session), k = same.indexOf(a), near = same.slice(Math.max(0, k - 2), k + 3);
  const close = () => go(undefined, { action: "" });
  return (
    <aside aria-label="Details" onKeyDown={(e) => { if (e.key === "Escape") close(); }} className="surface grid min-w-0 gap-6 p-6 *:min-w-0 max-xl:fixed max-xl:inset-y-0 max-xl:right-0 max-xl:z-30 max-xl:w-full max-xl:max-w-lg max-xl:content-start max-xl:overflow-y-auto xl:sticky xl:top-5 xl:max-h-[calc(100dvh-2.5rem)] xl:overflow-y-auto xl:rounded-3xl">
      <header className="flex items-start justify-between gap-4"><div className="min-w-0"><h2 className="text-xl font-semibold tracking-tight break-words">{a.did}</h2><p className="text-sm text-soft">{exact(a.t)}</p></div><Button onClick={close} label="Close"><X className="size-4" aria-hidden /></Button></header>
      <ActionPath a={a} />
      {a.why.length > 0 && <section className="rounded-2xl bg-asked-wash px-5 py-4"><h3 className="font-semibold text-asked-text">Why Thrianta stepped in</h3>{a.why.map((w) => <p key={w} className="break-words first-letter:uppercase">{w}</p>)}</section>}
      <Code>{a.with || a.action}</Code>
      <Facts list={[["Session", session(a.session)], ["Programs", a.programs.join(", ")], ["Addresses", a.sites.join(", ")]]} />
      {near.length > 1 && <section className="-mx-6"><h3 className="mb-2 px-6 font-semibold">Just before and after, in the same session</h3>{near.map((x) => <ActionRow key={x.id} a={x} open={x === a} onClick={() => show(x)} />)}</section>}
      <div className="flex flex-wrap gap-2.5">
        {i >= 0 && i < list.length - 1 && <Button onClick={() => show(list[i + 1])}>Earlier</Button>}
        {i > 0 && <Button onClick={() => show(list[i - 1])}>Later</Button>}
        <Button onClick={() => go("activity", { from: String(a.t - 300), to: String(a.t + 300), action: String(a.id) })}>Show what happened around it</Button>
      </div>
    </aside>
  );
}
