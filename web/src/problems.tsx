import { Bot, Check, ChevronRight, CircleAlert, FileLock2, FileText, Globe, KeyRound, type LucideIcon, Plug, Settings2, ShieldAlert, ShieldCheck, Sparkles, Terminal, Trash2, TriangleAlert, Wrench } from "lucide-react";
import { Fragment, type ReactNode, useEffect, useState } from "react";
import { Command } from "./control";
import { type Action, type Data, type Problem, count, setChecked, statusOf, time } from "./data";
import { type Props, Rows } from "./pages";
import { Badge, Button, Code, Heading, Panel } from "./ui";

const icons: Record<string, LucideIcon> = { "Files of Thrianta": FileLock2, "Orders from outside": ShieldAlert, Secret: KeyRound, "Agent settings": Settings2, "Deleted files": Trash2, "Connected server": Plug, Unusual: Sparkles, "New program": Bot, "Set up": Wrench };
const lanes: Record<string, LucideIcon> = { Commands: Terminal, "Reading files": FileText, "Changing files": FileText, Web: Globe, "Connected servers": Plug };
const tone = (p: Problem) => (p.checked ? "bg-raised text-soft" : p.urgent ? "bg-failed-wash text-failed-text" : "bg-asked-wash text-asked-text");

function Mark({ p }: { p: Problem }) {
  if (p.checked) return <Badge status="normal">Checked</Badge>;
  return <Badge status={p.urgent ? "failed" : "asked"}>{p.urgent ? "Look now" : "Check"}</Badge>;
}

export function ProblemRow({ p, onClick, open }: { p: Problem; onClick: () => void; open?: boolean }) {
  const Icon = icons[p.label] ?? TriangleAlert;
  return (
    <button type="button" onClick={onClick} aria-current={open || undefined} className={"flex w-full items-center gap-4 border-t border-line px-6 py-3.5 text-left hover:bg-raised " + (open ? "bg-raised" : "")}>
      <span className={"grid size-10 shrink-0 place-items-center rounded-full " + tone(p)}><Icon className="size-[18px]" aria-hidden /></span>
      <span className="min-w-0 flex-1">
        <span className="block font-medium break-words">{p.title}</span>
        <span className="mt-0.5 flex flex-wrap items-center gap-x-3 text-sm text-soft">
          <span className="sr-only">{p.checked ? "Checked" : p.urgent ? "Look now" : "Check"}</span>{p.label}{p.when && <span>{p.when}</span>}{p.actions.length > 1 && <span>{p.actions.length} times</span>}
        </span>
      </span>
      <ChevronRight className="size-4 shrink-0 text-soft" aria-hidden />
    </button>
  );
}

// ---- The way of the newest action, or of a thing to the agents that use it

function Plate({ icon: Icon, name, about, look = "" }: { icon: LucideIcon; name: string; about: ReactNode; look?: string }) {
  return (
    <li className="flex w-36 min-w-0 flex-col items-center text-center">
      <span className="plate" aria-hidden><span className="plate-foot" /><span className={"plate-top " + look}><Icon className="size-8" strokeWidth={1.75} /></span></span>
      <span className="mt-1 line-clamp-2 max-w-full font-semibold break-words">{name}</span>
      <span className="mt-1 text-sm text-soft">{about}</span>
    </li>
  );
}

function Path({ p, data, action }: { p: Problem; data: Data; action?: Action }) {
  const node = data.nodes.find((n) => n.id === p.node), users = node ? data.links.filter(([, to]) => to === node.id).map(([from]) => data.nodes.find((n) => n.id === from)!).filter(Boolean) : [];
  let steps: ReactNode[];
  if (action) {
    const ran = action.outcome.startsWith("Ran"), where = action.sites[0] ?? action.programs[0] ?? action.lane;
    steps = [
      <Plate key="a" icon={Bot} name={action.agent} about={action.folder ? "in " + action.folder : "Agent"} />,
      <Plate key="t" icon={ShieldCheck} look="text-accent" name="Thrianta" about={action.marked ? "stepped in" : "saw nothing risky"} />,
      <Plate key="w" icon={action.sites.length ? Globe : lanes[action.lane] ?? Wrench} look={ran ? (p.urgent ? "text-failed" : "text-asked") : ""} name={where} about={<Badge status={statusOf(action)}>{action.outcome}</Badge>} />,
    ];
  } else if (node && users.length) steps = [<Plate key="a" icon={Bot} name={users[0].name} about={users.length > 1 ? `and ${users.length - 1} more` : "can use it"} />, <Plate key="n" icon={icons[p.label] ?? Plug} look="text-asked" name={node.name} about={node.on ? "running" : node.status} />];
  else if (node) steps = [<Plate key="n" icon={node.column ? Plug : Bot} look="text-asked" name={node.name} about={node.on ? "running" : node.status} />];
  else return null;
  return (
    <ol aria-label="What went where" className="flex items-start justify-center gap-1 rounded-2xl bg-raised/60 px-4 pt-6 pb-5">
      {steps.map((s, i) => <Fragment key={i}>{i > 0 && <li aria-hidden className="mt-14 h-0.5 max-w-24 min-w-4 flex-1 rounded bg-accent" />}{s}</Fragment>)}
    </ol>
  );
}

// Each time that it happened, between the first and now.
function Times({ list, now, onOpen }: { list: Action[]; now: number; onOpen: (a: Action) => void }) {
  const first = list[list.length - 1].t, wide = Math.max(1, now - first);
  return (
    <section>
      <h3 className="mb-2 font-semibold">When it happened</h3>
      <div className="relative mx-1.5 h-9">
        <span aria-hidden className="absolute inset-x-0 top-1/2 h-px bg-line" />
        {list.map((a) => <button key={a.id} type="button" onClick={() => onOpen(a)} aria-label={"Open the action of " + time(a.t)} title={time(a.t)} style={{ left: ((a.t - first) / wide) * 100 + "%" }} className="group absolute inset-y-0 grid w-4 -translate-x-1/2 place-items-center"><span className="h-5 w-1.5 rounded-full bg-asked group-hover:h-8" /></button>)}
      </div>
      <p className="flex justify-between text-sm text-soft"><span>First {time(first)}</span><span>Now</span></p>
    </section>
  );
}

const views = [["all", "All"], ["now", "Look now"], ["check", "Check"], ["done", "Checked by you"]] as const;

export function ProblemsPage({ data, params, go }: Props) {
  const [error, setError] = useState("");
  const lists: Record<string, Problem[]> = { all: data.problems, now: data.problems.filter((p) => p.urgent), check: data.problems.filter((p) => !p.urgent), done: data.checked };
  const view = params.show && lists[params.show] ? params.show : "all", list = lists[view];
  const p = [...list, ...data.problems, ...data.checked].find((x) => x.title === params.open) ?? list[0];
  useEffect(() => setError(""), [p?.title]);
  const actions = p ? p.actions.map((i) => data.actions.find((a) => a.id === i)).filter((a) => !!a).sort((a, b) => b.t - a.t) : [];
  const openAction = (a: Action) => go("activity", { range: "all", from: "", to: "", agent: "", action: String(a.id) });
  return (
    <>
      <Heading title="Problems" about="Choose one to see what happened, why it matters and what to do. Thrianta judges a command by its text, so a harmless one can be here too." />
      <div role="group" aria-label="Which problems" className="surface mb-5 inline-flex max-w-full gap-1 overflow-x-auto rounded-full p-1">
        {views.map(([id, name]) => (
          <button key={id} type="button" aria-pressed={view === id} onClick={() => go(undefined, { show: id === "all" ? "" : id, open: "" })} className={"flex h-9 items-center gap-2 rounded-full px-4 text-sm font-medium whitespace-nowrap " + (view === id ? "bg-text text-panel" : "text-soft hover:text-text")}>
            {name}<span className={"min-w-6 rounded-full px-1.5 text-center leading-5 " + (view === id ? "bg-panel/20" : id === "now" && lists.now.length ? "bg-failed-wash text-failed-text" : "bg-raised")}>{lists[id].length}</span>
          </button>))}
      </div>
      {!p ? <Panel title={view === "done" ? "You have not checked one yet" : "Nothing to check"}><p className="text-soft">{view === "done" ? "Open a problem and choose “Mark as checked”. It then moves here, and comes back if it happens again." : "That holds for what Thrianta can see. “Not checked” lists what it cannot."}</p></Panel> : (
        <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
          <section aria-label="List" className="surface min-w-0 overflow-hidden rounded-3xl *:first:border-t-0 xl:sticky xl:top-5 xl:max-h-[calc(100dvh-2.5rem)] xl:overflow-y-auto">
            {list.map((x) => <ProblemRow key={x.title} p={x} open={x === p} onClick={() => { go(undefined, { open: x.title }); if (innerWidth < 1280) document.getElementById("problem")?.scrollIntoView(); }} />)}
          </section>
          <article id="problem" className="surface grid min-w-0 scroll-mt-5 gap-7 rounded-3xl p-6 *:min-w-0">
            <header>
              <div className="flex flex-wrap items-center gap-3 text-sm text-soft"><Mark p={p} />{p.label}{p.when && <span>{p.when}</span>}
                {p.key ? <span className="ml-auto"><Button main={!p.checked} onClick={async () => { const e = await setChecked(p.key, !p.checked); setError(e); if (!e) go(undefined, { open: "" }); }}><Check className="size-4" aria-hidden />{p.checked ? "Not checked after all" : "Mark as checked"}</Button></span> : <span className="ml-auto">Goes away when it is repaired</span>}
              </div>
              {error && <p role="alert" className="mt-3 text-sm font-medium text-failed-text first-letter:uppercase">{error}</p>}
              <h2 className="mt-3 text-2xl font-semibold tracking-tight text-balance break-words">{p.title}</h2>
            </header>
            <Path p={p} data={data} action={actions[0]} />
            <section className="max-w-[70ch]"><h3 className="mb-1 font-semibold">What happened</h3>{p.happened.map((s) => <p key={s} className="break-words">{s}</p>)}{p.part && <div className="mt-3"><Code>{p.part}</Code></div>}</section>
            <section className={"flex gap-3 rounded-2xl px-5 py-4 " + tone(p)}><CircleAlert className="mt-0.5 size-5 shrink-0" aria-hidden /><div><h3 className="font-semibold">Why it matters</h3><p className="max-w-[65ch] text-text">{p.why}</p></div></section>
            <section><h3 className="mb-2 font-semibold">What to do</h3><ol className="grid gap-2">{p.do.map((s, i) => { const run = s.match(/^Run: (.+)$/); return (
              <li key={s} className="flex items-center gap-3"><span aria-hidden className="grid size-7 shrink-0 place-items-center rounded-full bg-raised text-sm font-semibold">{i + 1}</span><span className="min-w-0">{run ? <>Run: <Command>{run[1]}</Command></> : s}</span></li>); })}</ol></section>
            {actions.length > 1 && <Times list={actions} now={data.made} onOpen={openAction} />}
            {actions.length > 0 && <section className="-mx-6"><h3 className="mb-2 px-6 font-semibold">{actions.length === 1 ? "The action" : actions.length > 5 ? "The last 5 of " + count(actions.length, "action") : "The actions"}</h3><Rows list={actions.slice(0, 5)} onOpen={openAction} /></section>}
            {(actions[0] || p.node) && <div className="flex flex-wrap gap-3">
              {actions[0] && <Button onClick={() => go("activity", { from: String(actions[0].t - 300), to: String(actions[0].t + 300), agent: "" })}>Show what happened around it</Button>}
              {p.node && data.nodes.some((n) => n.id === p.node) && <Button onClick={() => go("agents", { open: p.node })}>Show its details</Button>}
            </div>}
          </article>
        </div>
      )}
    </>
  );
}
