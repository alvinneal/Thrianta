import { Bug, GitCompareArrows, type LucideIcon, Plug, ShieldCheck } from "lucide-react";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { Filter, Lines, Row, Stage, State } from "../src/board";
import { Command } from "../src/control";
import { count, exact, number } from "../src/data";
import type { Props } from "../src/pages";
import { type Look, shelve } from "../src/shelf-data";
import { Badge, Button, Empty, Facts, Heading, Panel } from "../src/ui";
import { type Backend, type Server, readServers, useServers } from "./link";

const states: Record<Server["state"], { name: string; short: string; look: Look; icon: LucideIcon }> = {
  malware: { name: "Known malware", short: "Malware", look: "failed", icon: Bug }, changed: { name: "Changed since you approved it", short: "Changed", look: "asked", icon: GitCompareArrows },
  new: { name: "Not approved", short: "New", look: "normal", icon: Plug }, approved: { name: "As you approved it", short: "Approved", look: "good", icon: ShieldCheck },
};
const order = Object.keys(states) as Server["state"][];
const most = 40; // packages before "Show all"
const holds = (s: Server) => (s.extension ? "An editor extension" : s.packages.length ? count(s.packages.length, "package") : s.remote ? "Runs on another computer" : "Packages not known");
const starts = (s: Server) => (s.extension ? "When its editor wants, nothing blocks it" : s.guarded ? (s.state === "approved" ? "Only as you approved it" : "Blocked until you approve it") : "Always, nothing blocks it");
// The name is from a settings file, and the person may paste this into a terminal.
const approve = (s: Server) => "thrianta sbom --approve" + (/^\w[\w.@/ -]*$/.test(s.name) ? ` --for "${s.name}"` : "");

export function ServersPage({ backend, params, go }: Pick<Props, "params" | "go"> & { backend: Backend }) {
  const { found, error, busy } = useServers(), read = () => void readServers(backend);
  useEffect(read, [backend]);
  const list = useMemo(() => (found?.servers ?? []).toSorted((a, b) => order.indexOf(a.state) - order.indexOf(b.state)), [found]);
  const shelves = useMemo(() => {
    const top = Math.max(2, ...list.map((s) => s.packages.length));
    return shelve("block", order.map((o) => [{ id: o, name: states[o].short, rack: false, pick: false }, list.filter((s) => s.state === o).map((s) => ({ id: s.id, name: s.name, group: o, high: s.packages.length / top, look: states[o].look }))] as Parameters<typeof shelve>[1][number]).filter(([, l]) => l.length));
  }, [list]);
  const bad = list.filter((s) => s.state === "malware").length, changed = list.filter((s) => s.state === "changed").length, fresh = list.filter((s) => s.state === "new").length;
  const head = (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <Heading title={!found || error ? "Servers" : bad ? `${count(bad, "server")} with known malware` : changed ? `${count(changed, "server")} changed` : fresh ? `${count(fresh, "server")} not approved` : "Servers"} about="The MCP servers that your agents use: what is in them, and whether they are as you approved them." />
      <Button onClick={read}>{busy ? "Reading the files" : "Check again"}</Button>
    </div>
  );
  // An error can mean that somebody changed the approvals. An old all-clear must not stay then.
  if (error) return <>{head}<p role="alert" className="rounded-2xl bg-failed-wash px-5 py-3 font-medium break-words text-failed-text">{error}</p></>;
  const open = list.find((s) => s.id === params.open) ?? list[0], show = (id: string) => go(undefined, { open: id }, true);
  if (!found || !open) return <>{head}<section className="surface rounded-3xl"><Empty>{found ? "The last scan found no MCP servers. After you add one, run “thrianta scan”." : "Reading the files of your servers."}</Empty></section></>;
  const options: [string, string, number][] = [["all", "All", list.length], ...order.map((o): [string, string, number] => [o, states[o].name, list.filter((s) => s.state === o).length]).filter(([, , n]) => n)];
  const kind = options.some(([k]) => k === params.show) ? params.show! : "all", state = states[open.state];
  return (
    <>
      {head}
      {!found.checked && <div className="mb-5 rounded-2xl bg-asked-wash px-5 py-3 text-asked-text"><strong className="font-semibold">Not everything was checked for known malware.</strong> Thrianta needs a list for that, which it does not have for all packages. To get or renew it, run: <Command>{`"${found.guard}" update`}</Command></div>}
      <Stage title="What your agents connect to" about="A taller block has more packages in it." legend={options.slice(1).map(([o, name]) => [states[o as Server["state"]].look, name])} left={list.length - shelves.items.length}
        picture={{ shelves, chosen: open.id, onPick: show, about: "MCP servers as blocks, grouped by whether you approved them.", card: (id) => { const s = list.find((x) => x.id === id); return s && <Lines list={[s.name, states[s.state].name, holds(s)]} />; } }}>
        <header><h2 className="text-xl font-semibold tracking-tight break-words">{open.name}</h2><p className="text-sm break-words text-soft">{open.agents.length ? (open.extension ? "Comes from " : "Used by ") + open.agents.join(", ") : "No agent uses it now"}</p></header>
        <State look={state.look} icon={state.icon}>{state.name}</State>
        <Facts list={[[open.extension ? "Extension" : "Package", open.main], ["In it", open.extension ? "" : holds(open)], ["Starts", starts(open)], ["Approved", open.approved ? exact(open.approved) : ""], ["Malware list", open.extension ? "Does not have extensions" : open.packages.length ? (found.checked ? "Of " + exact(found.checked) : "Not complete") : ""]]} />
        {open.malware.length > 0 && <Part title="What was found"><p>A package in it is malicious: {open.malware.join(", ")}. {open.guarded ? "thrianta-guard does not start it." : "Remove the server from the settings of your agents."} Then replace the keys and passwords that it could read.</p></Part>}
        {open.changes.length > 0 && <Part title="What changed"><Texts list={open.changes} /></Part>}
        {open.unknown && <Part title={open.extension ? "What Thrianta cannot see" : "Why its packages are not known"}><p className="break-words first-letter:uppercase">{open.unknown}.</p></Part>}
        {open.notes.some((n) => !n.startsWith("not resolved")) && <Part title="Good to know"><Texts list={open.notes.filter((n) => !n.startsWith("not resolved"))} /></Part>}
        {open.state !== "malware" && !(open.guarded && open.state === "approved") && <Part title="What you can do">
          {!open.guarded && open.state !== "approved" && <p>If it is right, approve it in a terminal. Thrianta then shows when it changes: <Command>{approve(open)}</Command></p>}
          {!open.remote && !open.unknown && <p className="mt-2">{open.guarded ? "Approve it in a terminal, with the command from the settings of the agent" : "To also block it when it changes, start it with thrianta-guard"}: <Command>{`"${found.guard}" approve NAME -- COMMAND`}</Command></p>}
        </Part>}
      </Stage>
      <div className="my-5"><Filter options={options} value={kind} onPick={(v) => go(undefined, { show: v === "all" ? "" : v }, true)} /></div>
      <section aria-label="List" className="surface overflow-hidden rounded-3xl *:first:border-t-0">
        {list.filter((s) => kind === "all" || s.state === kind).map((s) => <Row key={s.id} icon={states[s.state].icon} look={states[s.state].look} name={s.name} about={s.main || holds(s)} middle={states[s.state].name} end={s.main ? holds(s) : ""} open={s === open} onClick={() => show(s.id)} />)}
      </section>
      {open.packages.length > 0 && <div className="mt-5"><Packages key={open.id} server={open} /></div>}
    </>
  );
}

function Packages({ server }: { server: Server }) {
  const [all, setAll] = useState(false), rank = (p: Server["packages"][number]) => (p.bad ? 0 : p.scripts.length ? 1 : p.planned ? 2 : 3);
  const list = server.packages.toSorted((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name)), scripts = list.filter((p) => p.scripts.length).length;
  return (
    <Panel flush title={"What is in " + server.name} about={`${count(list.length, "package")}. ${scripts ? `${scripts === 1 ? "One of them runs" : number(scripts) + " of them run"} a script at the install or at each start.` : "None of them runs a script at the install."}`}>
      <ul className="grid sm:grid-cols-2">
        {(all ? list : list.slice(0, most)).map((p, i) => (
          <li key={i} className="flex min-w-0 items-center gap-3 border-t border-line px-6 py-2.5">
            <span className="min-w-0 flex-1"><span className="font-medium break-words">{p.name}</span> <span className="text-sm break-words text-soft">{p.version || "version not fixed"}, {p.type}{p.scripts.length > 0 && ", runs " + p.scripts.join(", ")}</span></span>
            {p.bad ? <Badge status="failed">Malware</Badge> : p.scripts.length > 0 ? <Badge status="asked">Runs a script</Badge> : p.planned && <Badge status="normal">Not downloaded yet</Badge>}
          </li>))}
      </ul>
      {!all && list.length > most && <div className="border-t border-line px-6 py-3"><Button onClick={() => setAll(true)}>Show all {number(list.length)}</Button></div>}
    </Panel>
  );
}

const Part = ({ title, children }: { title: string; children: ReactNode }) => <section className="text-sm"><h3 className="mb-1.5 text-base font-semibold">{title}</h3><div className="text-soft">{children}</div></section>;
const Texts = ({ list }: { list: string[] }) => <ul className="grid gap-1.5">{list.slice(0, 12).map((t, i) => <li key={i} className="break-words">{t}</li>)}{list.length > 12 && <li>And {number(list.length - 12)} more. In a terminal: <Command>thrianta sbom --check --packages</Command></li>}</ul>;
