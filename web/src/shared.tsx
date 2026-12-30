import { OctagonX, Play } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { type Data, type Go, type Params, setPaused, time } from "./data";
import type { Props } from "./pages";
import { Button, Select } from "./ui";

// What the dashboard and the desktop app have in common around the pages.

const ranges: [string, string][] = [["1h", "Last hour"], ["24h", "Last 24 hours"], ["", "Last 7 days"], ["all", "All time"]];
const seconds: Record<string, number> = { "1h": 3600, "24h": 86400, "": 604800 };

// The time and the agent that are chosen, which all pages keep.
export function useProps(data: Data, params: Params, go: Go): Props {
  const newest = data.actions[0]?.t ?? data.made, oldest = data.actions[data.actions.length - 1]?.t ?? data.made - 3600;
  const range = params.range ?? "", agent = params.agent ?? "";
  const zoom = Number(params.from) > 0 && Number(params.to) > Number(params.from);
  const to = zoom ? Number(params.to) : Math.max(data.made, newest) + 1;
  const wanted = zoom ? Number(params.from) : range in seconds ? to - seconds[range] : oldest;
  const from = zoom ? wanted : Math.max(wanted, oldest - 60); // no empty time before the first action
  const actions = useMemo(() => data.actions.filter((a) => a.t >= from && a.t <= to && (!agent || a.agent === agent)), [data, from, to, agent]);
  const agents = useMemo(() => [...new Set(data.actions.map((a) => a.agent))].sort(), [data]);
  const controls = <>
    {agents.length > 1 && <Select label="Agent" value={agent} onChange={(v) => go(undefined, { agent: v })} options={[["", "All agents"], ...agents.map((a): [string, string] => [a, a])]} />}
    {zoom ? <Button onClick={() => go(undefined, { from: "", to: "" })} label="Remove the chosen time">{time(from)} to {time(to)}<span aria-hidden>×</span></Button>
      : <Select label="Time" value={range} onChange={(v) => go(undefined, { range: v })} options={ranges} />}
  </>;
  return { data, actions, from, to, params, go, controls, onZoom: (a: number, b: number) => go(undefined, { from: String(Math.round(a)), to: String(Math.round(b)) }) };
}

export function Stop({ paused }: { paused: boolean }) {
  const [wait, setWait] = useState(false), [error, setError] = useState("");
  useEffect(() => { setWait(false); setError(""); }, [paused]);
  const Icon = paused ? Play : OctagonX;
  return (
    <>
      {error && <p role="alert" className="order-last basis-full text-sm font-medium text-failed-text first-letter:uppercase">{error}</p>}
      <button type="button" disabled={wait} title={paused ? undefined : "Something looks suspicious? This refuses every new action of all agents."}
        onClick={async () => { setWait(true); const e = await setPaused(!paused); setError(e); if (e) setWait(false); }}
        className={"inline-flex h-10 items-center gap-2 rounded-full border px-4 text-sm font-medium whitespace-nowrap disabled:opacity-60 " + (paused ? "border-transparent bg-text text-panel hover:opacity-85" : "border-transparent bg-failed-wash text-failed-text hover:border-failed")}>
        <Icon className="size-4" aria-hidden />{paused ? "Let agents go on" : "Stop all agents"}
      </button>
    </>
  );
}
