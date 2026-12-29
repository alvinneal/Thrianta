import { AppWindow, ArrowUpRight, Bot, Cog, EyeOff, FileCog, KeyRound, type LucideIcon, NotebookText, Plug, Puzzle, ScanEye, ShieldCheck, Terminal } from "lucide-react";
import { type ReactNode, useMemo } from "react";
import { Filter, Lines, Row, Stage, State } from "./board";
import { type Action, type Blind, type Change, type Data, type Go, type Params, type Status, count, number } from "./data";
import { type Look, shelve } from "./shelf-data";
import { Badge, Button, Empty, Heading } from "./ui";

export type Props = { data: Data; actions: Action[]; from: number; to: number; params: Params; go: Go; onZoom: (from: number, to: number) => void; controls: ReactNode };

// ---- Changes

const icons: Record<string, LucideIcon> = { note: NotebookText, agent: Bot, program: Terminal, extension: Puzzle, "settings file": FileCog, "connected server": Plug, "key or login": KeyRound, service: AppWindow };
const marks: Record<string, Status> = { new: "asked", gone: "failed" };

// All that happened to one thing between two scans.
type Thing = { id: string; name: string; kind: string; when: string; notes: boolean; all: Change[]; look: boolean };

export function ChangesPage({ data, params, go }: Props) {
  const things = useMemo(() => {
    const all = [...Map.groupBy(data.changes, (c) => [c.when, c.kind === "note", c.item, c.open].join("\n"))].map(([id, l]): Thing => ({ id, name: l[0].item, kind: l.find((c) => c.kind)?.kind ?? "", when: l[0].when, notes: l[0].kind === "note", all: l.toSorted((a, b) => Number(!!b.why) - Number(!!a.why)), look: l.some((c) => c.why) }));
    return [...Map.groupBy(all, (t) => t.when)].flatMap(([, l]) => l.sort((a, b) => Number(b.look) - Number(a.look) || b.all.length - a.all.length));
  }, [data]);
  const shelves = useMemo(() => {
    const top = Math.max(2, ...things.map((t) => t.all.length));
    return shelve("block", [...Map.groupBy(things, (t) => t.when)].map(([when, l]) => [{ id: "scan " + when, name: when, rack: false, pick: false }, l.map((t) => ({ id: t.id, name: t.name, group: "scan " + when, high: (t.all.length - 1) / (top - 1), look: (t.look ? "asked" : "normal") as Look }))]));
  }, [things]);
  const n = things.filter((t) => t.look).length, title = !things.length ? "Changes" : n ? count(n, "thing") + " to look at" : "Only ordinary changes";
  const about = "What was added, changed or removed between scans. What can give an agent more power is marked, with the reason. The rest is updates and the like.";
  const open = things.find((t) => t.id === params.open) ?? things[0], show = (id: string) => go(undefined, { open: id }, true);
  if (!open) return <><Heading title={title} about={about} /><section className="surface rounded-3xl"><Empty>Changes show up from the second scan on. Run “thrianta scan” now and then.</Empty></section></>;
  const kinds: [string, string, (t: Thing) => boolean][] = [["all", "All", () => true], ["look", "To look at", (t) => t.look], ["rest", "Ordinary", (t) => !t.look]];
  const kind = kinds.find(([k]) => k === params.show) ?? kinds[0], list = things.filter(kind[2]);
  const target = open.all.map((c) => c.open).find((id) => id && (open.notes ? data.notes.some((x) => x.file === id) : data.nodes.some((x) => x.id === id)));
  const seen = (t: Thing) => (t.notes ? t.when : "Scan of " + t.when);
  return (
    <>
      <Heading title={title} about={about} />
      <Stage title="What changed, and when" about="One section for each scan, the newest at the back. A taller block had more changes." legend={[["asked", "Look at it"], ["normal", "Ordinary"]]} left={things.length - shelves.items.length}
        picture={{ shelves, chosen: open.id, onPick: show, about: "Changed things as blocks, in one section for each scan.", card: (id) => { const t = things.find((x) => x.id === id); return t && <Lines list={[t.name, t.kind, ...t.all.slice(0, 3).map((c) => c.text), t.all.length > 3 ? `and ${number(t.all.length - 3)} more` : ""]} />; } }}>
        <header><h2 className="text-xl font-semibold tracking-tight break-words">{open.name}</h2><p className="text-sm text-soft first-letter:uppercase">{open.kind && open.kind + ", "}{open.kind ? seen(open).replace(/^S/, "s") : seen(open)}</p></header>
        {!open.look && <State look="normal">Nothing here stands out</State>}
        <ul className="grid gap-3">{open.all.map((c, i) => (
          <li key={i} className={"min-w-0 rounded-2xl px-4 py-3 " + (c.why ? "bg-asked-wash" : "bg-raised")}>
            <p className="flex items-start justify-between gap-3"><span className="min-w-0 font-medium break-words first-letter:uppercase">{c.text}</span>{marks[c.mark] && <Badge status="normal">{c.mark === "new" ? "New" : "Gone"}</Badge>}</p>
            {c.why && <p className="mt-1 text-sm text-asked-text">{c.why}</p>}
            {c.detail && <p className="mt-1 font-mono text-sm break-words text-soft">{c.detail}</p>}
          </li>))}
        </ul>
        {target && <div className="mt-auto"><Button main onClick={() => go(open.notes ? "memory" : "agents", { open: target })}>{open.notes ? "Read the note" : "Show what it can reach"}<ArrowUpRight className="size-4" aria-hidden /></Button></div>}
      </Stage>
      <div className="my-5"><Filter options={kinds.map(([k, name, f]) => [k, name, things.filter(f).length])} value={kind[0]} onPick={(v) => go(undefined, { show: v === "all" ? "" : v }, true)} /></div>
      <section aria-label="List" className="surface overflow-hidden rounded-3xl *:first:border-t-0">
        {list.map((t) => <Row key={t.id} icon={icons[t.kind] ?? Cog} look={t.look ? "asked" : "normal"} name={t.name} about={t.all[0].text.replace(/^./, (c) => c.toUpperCase()) + (t.all.length > 1 ? `, and ${number(t.all.length - 1)} more` : "")} middle={t.all.find((c) => c.why)?.why ?? "Ordinary"} end={t.when} open={t === open} onClick={() => show(t.id)} />)}
        {!list.length && <Empty>There are none.</Empty>}
      </section>
    </>
  );
}

// ---- Not checked

const parts: { id: string; name: string; about: string; look: Look; open: number; icon: LucideIcon; of: (d: Data) => Blind[] }[] = [
  { id: "not", name: "Not checked", about: "Thrianta does not look here, on purpose or not yet", look: "normal", open: 0, icon: EyeOff, of: (d) => d.blind.filter((b) => !b.partly) },
  { id: "part", name: "Seen in part", about: "Thrianta looked, but something can be missing", look: "asked", open: 0.45, icon: ScanEye, of: (d) => d.blind.filter((b) => b.partly) },
  { id: "seen", name: "Checked", about: "Thrianta looked at all of it", look: "good", open: 1, icon: ShieldCheck, of: (d) => d.seen },
];

export function CoveragePage({ data, params, go }: Props) {
  const spots = useMemo(() => parts.flatMap((p) => p.of(data).map((b, i) => ({ ...b, id: p.id + i, part: p }))), [data]);
  const shelves = useMemo(() => shelve("box", parts.map((p) => [{ id: p.id, name: p.name, rack: false, pick: false }, spots.filter((s) => s.part === p).map((s) => ({ id: s.id, name: s.name, group: p.id, high: p.open, look: p.look }))])), [spots]);
  const about = "What the last scan could not see. A problem in one of these places would not show up in this dashboard.", open = spots.find((s) => s.id === params.open) ?? spots[0], show = (id: string) => go(undefined, { open: id }, true);
  if (!data.scan || !open) return <><Heading title="Not checked" about={about} /><section className="surface rounded-3xl"><Empty>There was no scan yet, so nothing on this computer was checked. Run “thrianta scan”.</Empty></section></>;
  const wish = params.show ?? "gaps", options: [string, string, number][] = [["gaps", "All gaps", data.blind.length], ...parts.map((p): [string, string, number] => [p.id, p.name, p.of(data).length])];
  const kind = options.some(([k]) => k === wish) ? wish : "gaps", list = spots.filter((s) => (kind === "gaps" ? s.part.id !== "seen" : s.part.id === kind));
  return (
    <>
      <Heading title="Not checked" about={about} />
      <Stage title="Where Thrianta looked" about={`Open boxes were checked, closed ones were not. Scan of ${data.scan}.`} legend={parts.map((p) => [p.look, p.name])} left={spots.length - shelves.items.length}
        picture={{ shelves, chosen: open.id, onPick: show, about: "Places as boxes: closed, half open or open.", card: (id) => { const s = spots.find((x) => x.id === id); return s && <Lines list={[s.name, s.part.about]} />; } }}>
        <header><h2 className="text-xl font-semibold tracking-tight break-words">{open.name}</h2></header>
        <State look={open.part.look} icon={open.part.icon}>{open.part.about}</State>
        <section><h3 className="mb-2 font-semibold">{open.part.id === "seen" ? "What it found" : "Why"}</h3><ul className="grid gap-2">{open.reason.split("; ").map((r, i) => <li key={i} className="break-words text-soft first-letter:uppercase">{r}</li>)}</ul></section>
      </Stage>
      <div className="my-5"><Filter options={options} value={kind} onPick={(v) => go(undefined, { show: v === "gaps" ? "" : v }, true)} /></div>
      <section aria-label="List" className="surface overflow-hidden rounded-3xl *:first:border-t-0">
        {list.map((s) => <Row key={s.id} icon={s.part.icon} look={s.part.look} name={s.name} about={s.part.name} middle={s.reason.split("; ")[0]} end="" open={s === open} onClick={() => show(s.id)} />)}
        {!list.length && <Empty>There are none.</Empty>}
      </section>
    </>
  );
}
