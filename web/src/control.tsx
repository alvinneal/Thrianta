import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { type Note, type Tool, count, exact, number, setTool, time } from "./data";
import { Drawer, type Props } from "./pages";
import { Badge, Button, Code, Empty, Facts, Heading, Panel } from "./ui";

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

const plain = (name: string) => name.replace(/^mcp__/, "");
const head = "border-b border-line px-3 py-2 font-medium first:pl-6 last:pr-6", cell = "px-3 py-3 align-top first:pl-6 last:pr-6";

export function ToolsPage({ data, go }: Props) {
  const [error, setError] = useState("");
  const set = async (name: string, right: "ask" | "block") => setError(await setTool(name, right));
  const Buttons = ({ name, right }: { name: string; right: string }) => (
    <div className="flex flex-wrap gap-2">
      {right !== "ask" && right !== "block" && <Button onClick={() => set(name, "ask")} label={"Always ask about " + plain(name)}>Always ask</Button>}
      {right !== "block" && <Button onClick={() => set(name, "block")} label={"Block " + plain(name)}>Block</Button>}
    </div>
  );
  const Table = ({ list, whole }: { list: Tool[]; whole?: Tool }) => (
    <div className="overflow-x-auto"><table className="w-full min-w-3xl table-fixed text-left text-sm">
      <thead className="text-soft"><tr>{[["Tool", "w-[24%]"], ["What happens", ""], ["Used", "w-[14%]"], ["Make it stricter", "w-60"]].map(([h, width]) => <th key={h} scope="col" className={head + " " + width}>{h}</th>)}</tr></thead>
      <tbody>{list.map((t) => (
        <tr key={t.name} className="border-b border-line last:border-0">
          <td className={cell + " font-medium break-all"}>{t.tool}</td>
          <td className={cell}>
            {t.right === "block" || t.right === "ask" ? <Badge status={t.right === "block" ? "failed" : "asked"}>{t.right === "block" ? "Blocked" : "Asks each time"}</Badge> : <span className="first-letter:uppercase inline-block">{t.words}</span>}
            {(t.right === "block" || t.right === "ask") && t.right !== whole?.right && <div className="mt-1.5 flex flex-wrap items-center gap-2 text-soft">To undo: <Command>{"thrianta tools reset " + plain(t.name)}</Command></div>}
          </td>
          <td className={cell + " whitespace-nowrap"}>{t.uses ? <button type="button" className="text-left text-link hover:underline" onClick={() => go("activity", { q: t.server ? t.name : t.name + ":", range: "all", from: "", to: "", agent: "" })}>{count(t.uses, "time")}</button> : <span className="text-soft">Not yet</span>}{t.last > 0 && <div className="text-soft">{time(t.last)}</div>}</td>
          <td className={cell + " whitespace-nowrap"}><Buttons name={t.name} right={t.right} /></td>
        </tr>))}</tbody>
    </table></div>
  );
  const servers = [...new Set(data.tools.map((t) => t.server))].filter(Boolean);
  return (
    <>
      <Heading title="Tools" about="What agents may use without asking you. Here you can only make it stricter. To allow more, use the terminal, so that nothing in your browser can do it." />
      {error && <p role="alert" className="mb-5 rounded-md border border-failed bg-failed-wash px-4 py-2.5 font-medium text-failed-text first-letter:uppercase">{error}</p>}
      <div className="grid gap-5">
        {servers.map((s) => {
          const whole = data.tools.find((t) => t.server === s && !t.tool), list = data.tools.filter((t) => t.server === s && t.tool);
          return (
            <Panel flush key={s} title={"Server: " + s} about={whole?.right ? <span className="flex flex-wrap items-center gap-2">{whole.right === "block" ? "The whole server is blocked." : "You are asked each time about every tool of this server."} To undo: <Command>{"thrianta tools reset " + s}</Command></span> : "Each new tool of this server gets a question at its first use."}
              side={whole?.right !== "block" && <Button onClick={() => set("mcp__" + s, "block")}>Block the whole server</Button>}>
              {list.length > 0 && <Table list={list} whole={whole} />}
            </Panel>
          );
        })}
        {!servers.length && <Panel title="No tools of connected servers yet"><p className="text-soft">When an agent uses one for the first time, Thrianta asks you, and it shows up here.</p></Panel>}
        <Panel flush title="Tools of the agents themselves" about="Normal rules: Thrianta looks at each use, and asks if it is risky."><Table list={data.tools.filter((t) => !t.server)} /></Panel>
      </div>
    </>
  );
}

export function MemoryPage({ data, params, go }: Props) {
  const open = data.notes.find((n) => n.file === params.open), wait = data.notes.filter((n) => !n.confirmed), kept = data.notes.filter((n) => n.confirmed);
  const days = (n: Note) => Math.ceil((n.ends - data.made) / 86400);
  const until = (n: Note) => (!n.ends ? "Stays" : days(n) <= 0 ? "Expires soon" : days(n) === 1 ? "Expires in 1 day" : `Expires in ${number(days(n))} days`);
  const Table = ({ list }: { list: Note[] }) => (
    <div className="overflow-x-auto"><table className="w-full min-w-3xl table-fixed text-left text-sm">
      <thead className="text-soft"><tr>{[["Note", ""], ["Written by", "w-[30%]"], ["Last change", "w-[14%]"], ["How long", "w-44"]].map(([h, width]) => <th key={h} scope="col" className={head + " " + width}>{h}</th>)}</tr></thead>
      <tbody>{list.map((n) => (
        <tr key={n.file} onClick={() => go(undefined, { open: n.file })} className="cursor-pointer border-b border-line last:border-0 hover:bg-raised">
          <td className={cell}><button type="button" className="text-left font-medium break-all">{n.name}</button><div className="break-all text-soft">{n.project}</div></td>
          <td className={cell}><span className="inline-block first-letter:uppercase">{n.by}</span>{n.warn && <div className="font-medium text-asked-text first-letter:uppercase">{n.warn}</div>}</td>
          <td className={cell + " whitespace-nowrap text-soft"}>{time(n.changed)}</td>
          <td className={cell + " whitespace-nowrap " + (n.ends && days(n) <= 7 ? "font-medium text-asked-text" : "")}>{until(n)}</td>
        </tr>))}</tbody>
    </table></div>
  );
  return (
    <>
      <Heading title="Memory" about="Notes that Claude Code writes for itself and reads again in later sessions. A wrong or planted one would mislead it each time, so notes that you do not confirm expire." />
      <div className="grid gap-5">
        {wait.length > 0 && <Panel flush title={count(wait.length, "note") + " not confirmed"} about={<span className="flex flex-wrap items-center gap-2">Read them here. If they are right, run: <Command>thrianta memory confirm all</Command></span>}><Table list={wait} /></Panel>}
        {kept.length > 0 && <Panel flush title={`Confirmed by you (${kept.length})`} about="They stay until something changes them."><Table list={kept} /></Panel>}
        {!data.notes.length && <Panel flush title="No notes"><Empty>Claude Code has not written any notes that Thrianta knows of.</Empty></Panel>}
      </div>
      {open && (
        <Drawer title={open.name} onClose={() => go(undefined, { open: "" })}>
          <Badge status={open.confirmed ? "normal" : "asked"}>{open.confirmed ? "Confirmed by you" : "Not confirmed"}</Badge>
          {open.warn && <p className="font-medium text-asked-text first-letter:uppercase">{open.warn}</p>}
          <Code>{open.text || "(empty)"}</Code>
          <Facts list={[["Project", open.project], ["Written by", open.by], ["Last change", exact(open.changed)], ["How long", until(open)], ["Versions", number(open.versions) + ", all kept"], ["File", open.file]]} />
          {!open.confirmed && <section><h3 className="mb-2 font-semibold">If it is right</h3><Command>{"thrianta memory confirm " + open.version}</Command></section>}
          <p className="text-sm text-soft">If it is wrong, delete the file or correct it. Keys in the text are hidden here.</p>
        </Drawer>
      )}
    </>
  );
}
