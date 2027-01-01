import { FileMinus, FilePen, FilePlus, Folder, TriangleAlert } from "lucide-react";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { Button, Empty, Heading, Panel } from "../src/ui";
import { count } from "../src/data";
import { type Backend, type Change, type Review, useView, visible } from "./link";

const settle = 700; // milliseconds, as in answers.tsx
const around = 3; // unchanged lines beside a changed one
const most = 4_000_000; // comparisons. A larger file is shown as all old, then all new

// Tabs are part of code. Everything else that cannot be seen is written out.
const code = (s: string) => s.split("\t").map(visible).join("\t");
type Line = { sign: "+" | "-" | " "; text: string; at: number } | { skipped: number };

export function lines(before: string, after: string): Line[] {
  const split = (s: string) => { const l = s.split("\n"); if (l.at(-1) === "") l.pop(); else l[l.length - 1] += "  (no new line at the end)"; return l; };
  const a = before ? split(before) : [], b = after ? split(after) : [];
  let top = 0, end = 0;
  while (top < a.length && top < b.length && a[top] === b[top]) top++;
  while (end < a.length - top && end < b.length - top && a.at(-1 - end) === b.at(-1 - end)) end++;
  const n = a.length - top - end, m = b.length - top - end, all: Exclude<Line, { skipped: number }>[] = [];
  const same = (i: number, j: number) => all.push({ sign: " ", text: a[i], at: j + 1 });
  for (let i = 0; i < top; i++) same(i, i);
  let i = 0, j = 0;
  if (n * m <= most) {
    // How many lines the rest of both has in common.
    const w = m + 1, common = new Uint32Array((n + 1) * w);
    for (let x = n - 1; x >= 0; x--) for (let y = m - 1; y >= 0; y--)
      common[x * w + y] = a[top + x] === b[top + y] ? common[(x + 1) * w + y + 1] + 1 : Math.max(common[(x + 1) * w + y], common[x * w + y + 1]);
    while (i < n && j < m) {
      if (a[top + i] === b[top + j]) same(top + i++, top + j++);
      else if (common[(i + 1) * w + j] >= common[i * w + j + 1]) all.push({ sign: "-", text: a[top + i], at: top + ++i });
      else all.push({ sign: "+", text: b[top + j], at: top + ++j });
    }
  }
  while (i < n) all.push({ sign: "-", text: a[top + i], at: top + ++i });
  while (j < m) all.push({ sign: "+", text: b[top + j], at: top + ++j });
  for (let k = 0; k < end; k++) same(top + n + k, top + m + k);
  const near = new Uint8Array(all.length), out: Line[] = [];
  all.forEach((l, k) => { if (l.sign !== " ") near.fill(1, Math.max(0, k - around), k + around + 1); });
  for (let k = 0; k < all.length; k++) {
    const last = out.at(-1);
    if (near[k]) out.push(all[k]);
    else if (last && "skipped" in last) last.skipped++;
    else out.push({ skipped: 1 });
  }
  return out;
}

const icons = { added: FilePlus, changed: FilePen, deleted: FileMinus };
const words = { added: "Added", changed: "Changed", deleted: "Deleted" };

export function ReviewPage({ backend }: { backend: Backend }) {
  const { ready } = useView(), [chosen, setChosen] = useState(""), [done, setDone] = useState("");
  const one = ready.find((r) => r.id === chosen) ?? ready[0];
  return (
    <>
      <Heading title={one ? "Review the changes" : "Nothing to review"} about={one ? `The agent has ended. Its changes are not in ${one.project} until you apply them.` : "When an agent in the sandbox has ended, its changes come up here first. Your project stays as it is until you say yes."} />
      {done && <p role="status" className="mb-5 rounded-2xl bg-good-wash px-5 py-3 font-medium text-good">{done}</p>}
      {ready.length > 1 && <div role="group" aria-label="Tasks with changes" className="mb-5 flex flex-wrap gap-2">{ready.map((r, i) => <Button key={r.id} pressed={r === one} onClick={() => setChosen(r.id)}>Task {i + 1}</Button>)}</div>}
      {one && <Changes key={one.id} id={one.id} backend={backend} done={setDone} />}
    </>
  );
}

function Changes({ id, backend, done }: { id: string; backend: Backend; done: (what: string) => void }) {
  const [review, setReview] = useState<Review>(), [error, setError] = useState(""), [busy, setBusy] = useState(true);
  const [open, setOpen] = useState(""), [looked, setLooked] = useState<string[]>([]), [calm, setCalm] = useState(false), [sure, setSure] = useState(false);
  const look = () => {
    setBusy(true); setSure(false); setCalm(false);
    backend.look(id).then((r) => {
      // What needs a closer look is at the top.
      const changes = r.changes.toSorted((a, b) => Number(!a.why.length) - Number(!b.why.length));
      setReview({ ...r, changes }); setLooked([]); setOpen(""); setTimeout(() => setCalm(true), settle);
    }, (e) => setError(String(e))).finally(() => setBusy(false));
  };
  useEffect(look, [id]);
  const act = (what: Promise<string>) => { setBusy(true); setError(""); what.then(done, (e) => { setError(String(e)); look(); }); };
  if (!review) return error ? <Problem>{error}</Problem> : <p className="text-soft">Reading the changes.</p>;
  const { changes } = review, flagged = changes.filter((c) => c.why.length), left = flagged.filter((c) => !looked.includes(c.path)).length;
  const shown = changes.find((c) => c.path === open);
  const show = (c: Change) => { setOpen(c.path); setLooked((l) => [...l, c.path]); };
  const discard = sure
    ? <><Button onClick={() => setSure(false)}>Keep them</Button><Button main onClick={() => act(backend.discard(id).then(() => "The changes are gone. Your project is as it was."))}>Yes, throw them away</Button></>
    : <Button onClick={() => setSure(true)}>Discard</Button>;
  if (!review.number) return (
    <>
      {error && <Problem>{error}</Problem>}
      <Panel title="These changes cannot be applied" about={`${visible(review.refused)}. Nothing was changed.`} side={<div className="flex gap-2"><Button onClick={look}>Look again</Button>{discard}</div>}>
        <ul>{review.about.map(([path, why]) => <li key={path + why} className="border-t border-line py-2 text-sm first:border-t-0"><strong className="block font-mono font-medium break-all">{visible(path)}</strong><span className="text-soft">{visible(why)}</span></li>)}</ul>
      </Panel>
    </>
  );
  const can = !busy && !left && calm && !sure;
  return (
    <>
      {error && <Problem>{error}</Problem>}
      <div className="surface mb-5 flex flex-wrap items-center gap-x-6 gap-y-3 rounded-3xl px-6 py-4">
        <p className="min-w-0 flex-1"><strong className="font-semibold">{count(changes.length, "change")}</strong>
          <span className="block text-sm text-soft">{sure ? "This cannot be undone." : left ? `Open the ${left === 1 ? "one" : left} marked in red first. Then you can apply.` : flagged.length ? "You have looked at everything that is marked." : review.outside || review.whole ? "Read what is marked in red first." : "Nothing in it is unusual."}</span></p>
        <div className="flex gap-2">{discard}
          {!sure && <button type="button" disabled={!can} onClick={() => act(backend.apply(id, review.number).then((n) => `${count(n, "change")} ${n === 1 ? "is" : "are"} in your project now.`))} className="h-9 rounded-full bg-text px-4 text-sm font-medium whitespace-nowrap text-panel hover:opacity-85 disabled:opacity-40">Apply {changes.length === 1 ? "it" : `all ${changes.length}`}</button>}</div>
      </div>
      {review.whole && <Problem>{visible(review.whole)}</Problem>}
      {review.outside && <div role="alert" className="mb-5 rounded-2xl bg-failed-wash px-5 py-3 text-failed-text"><strong className="font-semibold">Some changes have nothing to do with the task</strong><pre className="mt-1 max-h-60 overflow-auto font-mono text-sm break-words whitespace-pre-wrap">{visible(review.outside)}</pre></div>}
      {[["New packages", review.new_packages], ["Other changes of packages", review.other_packages], ["Also worth knowing", review.notes]].map(([title, all]) => all.length > 0 && <section key={title as string} className="surface mb-5 rounded-2xl px-5 py-3"><h2 className="font-medium">{title}</h2><ul className="max-h-60 overflow-auto text-sm text-soft">{(all as string[]).map((l, i) => <li key={i} className="break-words">{visible(l)}</li>)}</ul></section>)}
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,5fr)_minmax(0,8fr)]">
        <Panel flush title="Files" about={flagged.length ? "The marked ones can do more than others." : undefined}>
          <ul className="max-h-[60dvh] overflow-auto">{changes.map((c) => { const Icon = c.note === "folder" ? Folder : icons[c.what]; return (
            <li key={c.path} className="border-t border-line"><button type="button" aria-pressed={c === shown} onClick={() => show(c)} className={"flex w-full items-start gap-3 px-6 py-3 text-left hover:bg-raised " + (c === shown ? "bg-raised" : "")}>
              <span className={"mt-0.5 grid size-8 shrink-0 place-items-center rounded-full " + (c.why.length ? "bg-failed-wash text-failed-text" : "bg-raised text-soft")}>{c.why.length ? <TriangleAlert className="size-4" aria-hidden /> : <Icon className="size-4" aria-hidden />}</span>
              <span className="min-w-0 flex-1"><strong className="block font-mono text-sm font-medium break-all">{visible(c.path)}</strong>
                <span className="block text-sm text-soft">{words[c.what]}{c.note && `, ${visible(c.note)}`}</span>
                {c.why.map((w) => <span key={w} className="block text-sm text-failed-text">{visible(w)}</span>)}</span>
            </button></li>); })}</ul>
          {review.left_out.length > 0 && <p className="border-t border-line px-6 py-3 text-sm text-soft">Left out, as tools make them again: {review.left_out.map(([p, n]) => `${visible(p)} (${count(n, "file")})`).join(", ")}</p>}
        </Panel>
        {shown ? <Panel flush title={shown.path.split("/").map(visible).at(-1)!} about={<span className="break-all">{visible(shown.path)}</span>}><Lines change={shown} /></Panel>
          : <Panel title="What changed"><Empty>Choose a file to see its lines.</Empty></Panel>}
      </div>
    </>
  );
}

const Problem = ({ children }: { children: ReactNode }) => <p role="alert" className="mb-5 rounded-2xl bg-failed-wash px-5 py-3 font-medium break-words text-failed-text">{children}</p>;

const looks = { "+": "bg-good-wash text-good", "-": "bg-failed-wash text-failed-text", " ": "" };
const step = 2000; // lines on the page at once

function Lines({ change: { path, note, before, after } }: { change: Change }) {
  const all = useMemo(() => before === null || after === null ? null : lines(before, after), [before, after]);
  const [most, setMost] = useState(step);
  useEffect(() => setMost(step), [path]);
  if (!all?.length) return <Empty>{all ? "The file is empty, or only its rights changed." : `There are no lines to show${note ? `: ${visible(note)}` : ""}.`}</Empty>;
  return (
    <div className="max-h-[60dvh] overflow-auto border-t border-line py-2 font-mono text-sm [font-variant-ligatures:none]">
      {all.slice(0, most).map((l, i) => "skipped" in l ? <p key={i} className="px-6 py-1 text-soft">{count(l.skipped, "unchanged line")}</p> : (
        <div key={i} className={"grid grid-cols-[3.5rem_1rem_minmax(0,1fr)] pr-4 " + looks[l.sign]}>
          <span aria-hidden className="pr-3 text-right text-soft select-none">{l.at}</span>
          <span>{l.sign === "+" ? <ins className="no-underline">+</ins> : l.sign === "-" ? <del className="no-underline">-</del> : " "}</span>
          <span className="break-all whitespace-pre-wrap">{code(l.text)}</span>
        </div>))}
      {all.length > most && <div className="px-6 py-3"><Button onClick={() => setMost(most + step)}>Show {all.length - most} more lines</Button></div>}
    </div>
  );
}
