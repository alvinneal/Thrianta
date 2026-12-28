import { ChevronRight, X } from "lucide-react";
import { type ReactNode, useEffect } from "react";
import { type Action, type Change, type Data, type Go, type Params, type Status, count } from "./data";
import { Badge, Button, Heading, Panel } from "./ui";

export type Props = { data: Data; actions: Action[]; from: number; to: number; params: Params; go: Go; onZoom: (from: number, to: number) => void; controls: ReactNode };

export function Drawer({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const f = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    addEventListener("keydown", f);
    return () => removeEventListener("keydown", f);
  });
  return (
    <aside aria-label="Details" className="fixed inset-y-0 right-0 z-20 w-full max-w-lg overflow-y-auto border-l border-line bg-panel shadow-2xl">
      <header className="sticky top-0 flex items-start justify-between gap-4 bg-panel px-6 pt-5 pb-3"><h2 className="text-xl font-semibold tracking-tight break-words">{title}</h2><Button onClick={onClose} label="Close"><X className="size-4" aria-hidden /></Button></header>
      <div className="grid gap-5 px-6 pb-8 *:min-w-0 *:justify-self-start [&>dl]:w-full [&>pre]:w-full [&>section]:w-full">{children}</div>
    </aside>
  );
}

export function ChangesPage({ data, go }: Props) {
  const title = (c: Change) => (c.kind === "note" ? "Notes of Claude Code, " : "Scan of ") + c.when;
  const groups = Map.groupBy(data.changes, title), n = data.changes.filter((c) => c.why).length;
  const looks: Record<string, Status> = { new: "asked", gone: "failed", changed: "normal" };
  const known = (c: Change) => (c.kind === "note" ? data.notes.some((x) => x.file === c.open) : data.nodes.some((x) => x.id === c.open));
  return (
    <>
      <Heading title={!data.changes.length ? "Changes" : n ? count(n, "change") + " to look at" : "Only ordinary changes"} about="What was added, changed or removed between scans. What can give an agent more power is shown first, with the reason. Updates and the like are below it." />
      <div className="grid gap-5">
        {groups.size ? [...groups].map(([name, all]) => {
          const look = all.filter((c) => c.why).sort((a, b) => Number(b.mark === "new") - Number(a.mark === "new")), items = [...Map.groupBy(all.filter((c) => !c.why), (c) => c.item + "\n" + c.kind)], rest = all.length - look.length;
          return (
            <Panel flush key={name} title={name} about={look.length ? undefined : "Nothing here stands out."}>
              {look.length > 0 && <ul>{look.map((c, i) => (
                <li key={i} className="flex flex-wrap items-start gap-x-4 gap-y-2 border-t border-line px-6 py-3 sm:flex-nowrap">
                  <span className="w-20 shrink-0"><Badge status={looks[c.mark] ?? "normal"}>{c.mark[0].toUpperCase() + c.mark.slice(1)}</Badge></span>
                  <div className="min-w-0 flex-1 break-words">
                    <p><span className="font-medium">{c.item}</span> {c.text} <span className="text-soft">({c.kind})</span></p>
                    <p className="text-soft">{c.why}</p>
                    {c.detail && <p className="mt-0.5 font-mono text-sm text-soft">{c.detail}</p>}
                  </div>
                  {known(c) && <Button onClick={() => go(c.kind === "note" ? "memory" : "agents", { open: c.open })} label={"Show details of " + c.item}>Details</Button>}
                </li>))}</ul>}
              {rest > 0 && <details className="group border-t border-line">
                <summary className="flex cursor-pointer list-none items-center gap-2 px-6 py-3 font-medium hover:bg-raised [&::-webkit-details-marker]:hidden"><ChevronRight className="size-4 text-soft group-open:rotate-90" aria-hidden />{count(rest, "ordinary change")}{items.length > 1 && <span className="font-normal text-soft">to {items.length} things</span>}</summary>
                <ul>{items.map(([key, l]) => (
                  <li key={key} className="grid gap-x-6 gap-y-1 border-t border-line px-6 py-2.5 md:grid-cols-[18rem_minmax(0,1fr)]">
                    <div className="min-w-0 break-words"><span className="font-medium">{l[0].item}</span>{l[0].kind && <span className="text-sm text-soft"> ({l[0].kind})</span>}</div>
                    <ul className="min-w-0 break-words">{l.map((c, i) => <li key={i}><span className="inline-block first-letter:uppercase">{c.text}</span>{c.detail && <span className="ml-3 font-mono text-sm text-soft">{c.detail}</span>}</li>)}</ul>
                  </li>))}</ul>
              </details>}
            </Panel>
          );
        }) : <Panel title="No changes"><p className="text-soft">Changes show up from the second scan on. Run “thrianta scan” now and then.</p></Panel>}
      </div>
    </>
  );
}

export function CoveragePage({ data }: Props) {
  const groups: [string, string, boolean][] = [["Not looked at", "Thrianta does not look here, on purpose or not yet.", false], ["Seen in part", "Thrianta looked, but something can be missing.", true]];
  return (
    <>
      <Heading title="Not checked" about={"A problem in one of these places would not show up in this dashboard." + (data.complete ? ` ${count(data.complete, "other check was", "other checks were")} complete.` : "")} />
      <div className="grid gap-5">
        {!data.scan && <Panel title="There was no scan yet"><p className="text-soft">So nothing on this computer was checked. Run “thrianta scan”.</p></Panel>}
        {groups.map(([title, about, partly]) => { const l = data.blind.filter((b) => b.partly === partly); return l.length > 0 && (
          <Panel flush key={title} title={`${title} (${l.length})`} about={about}>
            <ul>{l.map((b) => <li key={b.name + b.reason} className="grid gap-x-6 border-t border-line px-6 py-2.5 md:grid-cols-[18rem_minmax(0,1fr)]"><span className="font-medium break-words">{b.name}</span><span className="break-words text-soft">{b.reason}</span></li>)}</ul>
          </Panel>); })}
      </div>
    </>
  );
}
