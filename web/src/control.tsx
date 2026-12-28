import { Ban, Check, ChevronRight, Copy, Hand, type LucideIcon, NotebookText, Plug, ShieldCheck, Wrench } from "lucide-react";
import { type ComponentProps, lazy, type ReactNode, Suspense, useMemo, useState } from "react";
import { type Note, type Tool, count, exact, number, setTool, time } from "./data";
import type { Props } from "./pages";
import { ActionRow, Dial } from "./parts";
import { type Look, shelve } from "./shelf-data";
import { Button, Code, Empty, Facts, Heading } from "./ui";

const Shelf = lazy(() => import("./Shelf"));

// A command for the terminal: what the page does not do itself.
export function Command({ children }: { children: string }) {
  const [done, setDone] = useState(false);
  return (
    <span className="inline-flex max-w-full items-center gap-1 rounded-md bg-raised py-0.5 pr-0.5 pl-2.5 font-mono text-sm">
      <span className="min-w-0 break-all">{children}</span>
      <button type="button" aria-label={"Copy: " + children} title="Copy" className="grid size-7 shrink-0 place-items-center rounded text-soft hover:bg-panel hover:text-text"
        onClick={() => navigator.clipboard.writeText(children).then(() => { setDone(true); setTimeout(() => setDone(false), 1500); }, () => {})}>
        {done ? <Check className="size-4" aria-hidden /> : <Copy className="size-4" aria-hidden />}
      </button>
    </span>
  );
}

const washes: Record<Look, string> = { normal: "bg-raised text-soft", good: "bg-good-wash text-good", asked: "bg-asked-wash text-asked-text", failed: "bg-failed-wash text-failed-text" };
const colours: Record<Look, string> = { normal: "bg-normal", good: "bg-good", asked: "bg-asked", failed: "bg-failed" };

// The picture with its key, and the details beside it.
function Stage({ title, about, legend, left, picture, children }: { title: string; about: string; legend: [Look, string][]; left: number; picture: ComponentProps<typeof Shelf>; children: ReactNode }) {
  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_23rem]">
      <section aria-label={title} className="surface relative h-[26rem] overflow-hidden rounded-3xl sm:h-[34rem] xl:h-auto xl:min-h-[36rem]">
        <div className="pointer-events-none absolute inset-x-6 top-5 z-10 flex flex-wrap items-start justify-between gap-x-6 gap-y-1">
          <div className="max-w-80"><h2 className="text-lg font-semibold tracking-tight">{title}</h2><p className="text-sm text-soft max-sm:hidden">{about}{left > 0 && ` ${number(left)} more in the list below.`}</p></div>
          <ul className="flex flex-wrap gap-x-4 text-sm text-soft">{legend.map(([l, name]) => <li key={l} className="flex items-center gap-2"><span aria-hidden className={"size-2.5 rounded-[2px] " + colours[l]} />{name}</li>)}</ul>
        </div>
        <Suspense fallback={<p className="grid size-full place-items-center text-soft">Building the picture</p>}><Shelf {...picture} /></Suspense>
      </section>
      <aside id="detail" aria-label="Details" aria-live="polite" className="surface flex min-w-0 scroll-mt-5 flex-col gap-5 rounded-3xl p-6">{children}</aside>
    </div>
  );
}

function Filter({ options, value, onPick }: { options: [string, string, number][]; value: string; onPick: (v: string) => void }) {
  return (
    <div role="group" aria-label="Which ones" className="surface inline-flex max-w-full gap-1 overflow-x-auto rounded-full p-1">
      {options.map(([v, name, n]) => <button key={v} type="button" aria-pressed={value === v} onClick={() => onPick(v)} className={"flex h-9 items-center gap-2 rounded-full px-4 text-sm font-medium whitespace-nowrap " + (value === v ? "bg-text text-panel" : "text-soft hover:text-text")}>{name}<span className={"min-w-6 rounded-full px-1.5 text-center leading-5 " + (value === v ? "bg-panel/20" : "bg-raised")}>{number(n)}</span></button>)}
    </div>
  );
}

function Row({ icon: Icon, look, name, about, middle, end, open, onClick }: { icon: LucideIcon; look: Look; name: string; about: string; middle: ReactNode; end: string; open: boolean; onClick: () => void }) {
  return (
    <button type="button" aria-current={open || undefined} onClick={() => { onClick(); document.getElementById("detail")?.scrollIntoView({ block: "nearest" }); }} className={"grid w-full grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-4 border-t border-line px-6 py-3 text-left hover:bg-raised lg:grid-cols-[auto_minmax(0,2fr)_minmax(0,2fr)_minmax(0,1fr)_auto] " + (open ? "bg-raised" : "")}>
      <span className={"grid size-10 place-items-center rounded-full " + washes[look]}><Icon className="size-[18px]" aria-hidden /></span>
      <span className="min-w-0"><span className="block font-medium break-words">{name}</span><span className="text-sm break-words text-soft">{about}</span></span>
      <span className="text-sm break-words text-soft max-lg:hidden [&>span]:inline-block [&>span]:first-letter:uppercase"><span>{middle}</span></span>
      <span className="text-sm text-soft max-lg:hidden">{end}</span>
      <ChevronRight className="size-4 text-soft" aria-hidden />
    </button>
  );
}

const Lines = ({ list }: { list: string[] }) => <>{list.filter(Boolean).map((s, i) => <p key={i} className={i ? "text-soft first-letter:uppercase" : "font-semibold break-words"}>{s}</p>)}</>;

// ---- Tools

const own = "own", plain = (name: string) => name.replace(/^mcp__/, "");
const lookOf = (t: Tool): Look => (t.right === "block" ? "failed" : t.asks ? "asked" : "normal");
const used = (t: Tool) => (t.uses ? "Used " + count(t.uses, "time") : "Not used yet");

export function ToolsPage({ data, params, go }: Props) {
  const [error, setError] = useState(""), [busy, setBusy] = useState(false);
  const set = async (name: string, right: "ask" | "block") => { setBusy(true); setError(await setTool(name, right)); setBusy(false); };
  const wholes = useMemo(() => new Map(data.tools.filter((t) => t.server && !t.tool).map((t) => [t.server, t])), [data]), tools = useMemo(() => data.tools.filter((t) => t.tool), [data]);
  const shelves = useMemo(() => {
    const servers = [...new Set(data.tools.map((t) => t.server).filter(Boolean))].map((s) => ({ s, n: tools.filter((t) => t.server === s).reduce((n, t) => n + t.uses, 0) })).sort((a, b) => b.n - a.n).map((x) => x.s);
    const groups = [{ id: own, name: "Built in", rack: false, pick: false }, ...servers.map((s) => ({ id: "mcp__" + s, name: s, rack: true, pick: true }))];
    // The square root: otherwise one tool that is used a lot makes all others look unused.
    const top = Math.sqrt(Math.max(1, ...tools.map((t) => t.uses)));
    return shelve("block", groups.map((g) => [g, tools.filter((t) => (t.server ? "mcp__" + t.server : own) === g.id).map((t) => ({ id: t.name, name: t.tool, group: g.id, high: Math.sqrt(t.uses) / top, look: lookOf(t) }))]));
  }, [data, tools]);
  const server = params.open?.startsWith("mcp__") && data.tools.some((t) => "mcp__" + t.server === params.open) ? params.open.slice(5) : "";
  const open = tools.find((t) => t.name === params.open) ?? tools[0], show = (id: string) => go(undefined, { open: id }, true);
  const kinds: [string, string, (t: Tool) => boolean][] = [["all", "All", () => true], ["own", "Built in", (t) => !t.server], ["servers", "From connected servers", (t) => !!t.server], ["strict", "Asks or blocked", (t) => t.asks || t.right === "block"]];
  const kind = kinds.find(([k]) => k === params.show) ?? kinds[0], list = tools.filter(kind[2]);

  const Rights = ({ name, right, undo }: { name: string; right: string; undo: boolean }) => (
    <section className="grid gap-3">
      <div className="flex flex-wrap gap-2">
        {right !== "ask" && right !== "block" && <Button onClick={() => busy || set(name, "ask")} label={"Always ask about " + plain(name)}><Hand className="size-4" aria-hidden />Always ask</Button>}
        {right !== "block" && <Button onClick={() => busy || set(name, "block")} label={"Block " + plain(name)}><Ban className="size-4" aria-hidden />Block</Button>}
      </div>
      {undo ? <p className="text-sm text-soft">To undo it, run: <Command>{"thrianta tools reset " + plain(name)}</Command></p> : <p className="text-sm text-soft">Here you can only make it stricter.</p>}
    </section>
  );
  const State = ({ look, children }: { look: Look; children: ReactNode }) => { const Icon = look === "failed" ? Ban : look === "asked" ? Hand : ShieldCheck; return <p className={"flex items-center gap-3 rounded-2xl px-4 py-3 font-medium " + (look === "normal" ? "bg-raised" : washes[look])}><Icon className="size-5 shrink-0" aria-hidden /><span className="min-w-0 [&>span]:inline-block [&>span]:first-letter:uppercase"><span>{children}</span></span></p>; };

  const Detail = () => {
    if (server) {
      const whole = wholes.get(server), right = whole?.right ?? "", l = tools.filter((t) => t.server === server);
      return <>
        <header><h2 className="text-xl font-semibold tracking-tight break-words">{server}</h2><p className="text-sm text-soft">Connected server, {l.length ? count(l.length, "tool") + " used or allowed so far" : "no tool used yet"}</p></header>
        <State look={right === "block" ? "failed" : "asked"}>{right === "block" ? "The whole server is blocked" : right === "ask" ? "You are asked each time, about every tool" : "Each new tool gets a question at its first use"}</State>
        <Rights name={"mcp__" + server} right={right} undo={right === "block" || right === "ask"} />
        {l.length > 0 && <section><h3 className="mb-2 font-semibold">Its tools</h3><div className="flex flex-wrap gap-2">{l.map((t) => <button key={t.name} type="button" onClick={() => show(t.name)} className="max-w-full truncate rounded-full bg-raised px-3.5 py-1.5 text-sm font-medium hover:bg-line">{t.tool}</button>)}</div></section>}
      </>;
    }
    if (!open) return <Empty>No tool was used yet.</Empty>;
    const did = data.actions.filter((a) => a.action === open.name || a.action.startsWith(open.name + ":")), q = open.server ? open.name : open.name + ":", mine = open.right === "block" || open.right === "ask", all = { q, range: "all", from: "", to: "", agent: "" };
    return <>
      <header><h2 className="text-xl font-semibold tracking-tight break-words">{open.tool}</h2><p className="text-sm text-soft">{open.server ? <>Tool of <button type="button" onClick={() => show("mcp__" + open.server)} className="text-link hover:underline">{open.server}</button></> : "Built into the agent"}</p></header>
      <State look={lookOf(open)}>{open.right === "" && !open.server ? "Normal rules: Thrianta asks if a use is risky" : open.words}</State>
      <Rights name={open.name} right={open.right} undo={mine && wholes.get(open.server)?.right !== open.right} />
      {did.length > 0 ? <>
        <Dial list={did} onPick={(s) => go("activity", { ...all, status: s })} />
        <section className="-mx-6"><h3 className="mb-2 px-6 font-semibold">Last used</h3>{did.slice(0, 2).map((a) => <ActionRow key={a.id} a={a} onClick={() => go("activity", { range: "all", action: String(a.id) })} />)}</section>
        <div className="mt-auto"><Button main onClick={() => go("activity", all)}>Show {did.length === 1 ? "this action" : `all ${number(did.length)} actions`}</Button></div>
      </> : <p className="text-soft">No agent has used it yet.</p>}
    </>;
  };
  const card = (id: string) => { const t = tools.find((x) => x.name === id); return t ? <Lines list={[t.tool, t.server ? "Tool of " + t.server : "Built into the agent", t.words, used(t)]} /> : <Lines list={[id.slice(5), "Connected server", wholes.get(id.slice(5))?.words ?? ""]} />; };
  return (
    <>
      <Heading title="Tools" about="What agents may use without asking you. To allow more, use the terminal, so that nothing in your browser can do it." />
      {error && <p role="alert" className="mb-5 rounded-2xl bg-failed-wash px-5 py-3 font-medium text-failed-text first-letter:uppercase">{error}</p>}
      <Stage title="Which tools there are" about="A taller block was used more. Click one to see or change what it may do." legend={[["normal", "No question"], ["asked", "Asks you"], ["failed", "Blocked"]]} left={tools.length - shelves.items.length}
        picture={{ shelves, chosen: server ? "mcp__" + server : open?.name ?? "", onPick: show, card, about: "Tools as blocks, in one row for each server." }}>{Detail()}</Stage>
      <div className="my-5"><Filter options={kinds.map(([k, name, f]) => [k, name, tools.filter(f).length])} value={kind[0]} onPick={(v) => go(undefined, { show: v === "all" ? "" : v }, true)} /></div>
      <section aria-label="List" className="surface overflow-hidden rounded-3xl *:first:border-t-0">
        {list.map((t) => <Row key={t.name} icon={t.right === "block" ? Ban : t.server ? Plug : Wrench} look={lookOf(t)} name={t.tool} about={(t.server || "Built into the agent") + ", " + used(t).toLowerCase()} middle={t.words} end={t.last ? time(t.last) : ""} open={!server && t === open} onClick={() => show(t.name)} />)}
        {!list.length && <Empty>{kind[0] === "servers" ? "When an agent uses a tool of a connected server for the first time, Thrianta asks you, and it shows up here." : "There are none."}</Empty>}
      </section>
    </>
  );
}

// ---- Memory

const month = 30; // days until a note expires at the latest

export function MemoryPage({ data, params, go }: Props) {
  const days = (n: Note) => Math.ceil((n.ends - data.made) / 86400), soon = (n: Note) => n.ends > 0 && days(n) <= 7;
  const until = (n: Note) => (!n.ends ? "Stays" : days(n) <= 0 ? "Expires soon" : days(n) === 1 ? "Expires in 1 day" : `Expires in ${number(days(n))} days`);
  const lookAt = (n: Note): Look => (n.warn || soon(n) ? "asked" : n.confirmed ? "good" : "normal");
  const shelves = useMemo(() => {
    const all = [...Map.groupBy(data.notes, (n) => n.project)].sort((a, b) => b[1].length - a[1].length);
    return shelve("sheet", all.map(([p, l]) => [{ id: "project " + p, name: p, rack: false, pick: false }, l.map((n) => ({ id: n.file, name: n.name.replace(/\.md$/, ""), group: "project " + p, high: n.ends ? Math.max(0, Math.min(1, days(n) / month)) : 1, look: lookAt(n), copies: n.versions }))]));
  }, [data]);
  const open = data.notes.find((n) => n.file === params.open) ?? data.notes.find((n) => n.file === shelves.items[0]?.id), show = (id: string) => go(undefined, { open: id }, true);
  const kinds: [string, string, (n: Note) => boolean][] = [["all", "All", () => true], ["wait", "Not confirmed", (n) => !n.confirmed], ["kept", "Confirmed by you", (n) => n.confirmed]];
  const kind = kinds.find(([k]) => k === params.show) ?? kinds[0], list = data.notes.filter(kind[2]), wait = data.notes.filter((n) => !n.confirmed).length;
  const about = "Notes that Claude Code writes for itself and reads again in later sessions. A wrong or planted one would mislead it each time, so notes that you do not confirm expire.";
  if (!open) return <><Heading title="Memory" about={about} /><section className="surface rounded-3xl"><Empty>Claude Code has not written any notes that Thrianta knows of.</Empty></section></>;
  return (
    <>
      <Heading title="Memory" about={about} />
      <Stage title="What Claude Code remembers" about="A shorter sheet expires sooner. Sheets behind it are older versions. Click one to read it." legend={[["normal", "Not confirmed"], ["asked", "Look at it soon"], ["good", "Confirmed by you"]]} left={data.notes.length - shelves.items.length}
        picture={{ shelves, chosen: open.file, onPick: show, about: "Notes as sheets, in one row for each project.", card: (id) => { const n = data.notes.find((x) => x.file === id); return n && <Lines list={[n.name, n.project, n.warn, n.confirmed ? "Confirmed by you" : "Not confirmed", until(n)]} />; } }}>
        <header>
          <div className="flex items-start justify-between gap-3"><h2 className="min-w-0 text-xl font-semibold tracking-tight break-words">{open.name}</h2><span className={"rounded-full px-2.5 py-0.5 text-sm font-medium whitespace-nowrap " + (open.confirmed ? washes.good : washes.normal)}>{open.confirmed ? "Confirmed" : "Not confirmed"}</span></div>
          <p className="text-sm text-soft">{open.project}</p>
        </header>
        {(open.warn || soon(open)) && <p className={"rounded-2xl px-4 py-3 font-medium first-letter:uppercase " + washes.asked}>{open.warn || until(open)}</p>}
        <Code>{open.text || "(empty)"}</Code>
        <Facts list={[["Written by", open.by], ["Last change", exact(open.changed)], ["How long", until(open)], ["Versions", number(open.versions) + ", all kept"], ["File", open.file]]} />
        <section className="mt-auto grid gap-1.5 text-sm text-soft">
          {!open.confirmed && <p>If it is right, run: <Command>{"thrianta memory confirm " + open.version}</Command></p>}
          <p>If it is wrong, correct the file or delete it. Keys in the text are hidden here.</p>
        </section>
      </Stage>
      <div className="my-5 flex flex-wrap items-center gap-x-5 gap-y-3">
        <Filter options={kinds.map(([k, name, f]) => [k, name, data.notes.filter(f).length])} value={kind[0]} onPick={(v) => go(undefined, { show: v === "all" ? "" : v }, true)} />
        {wait > 1 && <p className="text-sm text-soft">When you have read them all and they are right: <Command>thrianta memory confirm all</Command></p>}
      </div>
      <section aria-label="List" className="surface overflow-hidden rounded-3xl *:first:border-t-0">
        {list.map((n) => <Row key={n.file} icon={n.confirmed ? Check : NotebookText} look={lookAt(n)} name={n.name} about={n.project + (n.warn ? ", " + n.warn : "")} middle={"Written by: " + n.by} end={until(n)} open={n === open} onClick={() => show(n.file)} />)}
        {!list.length && <Empty>There are none.</Empty>}
      </section>
    </>
  );
}
