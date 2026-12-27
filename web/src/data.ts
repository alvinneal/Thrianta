import { useEffect, useRef, useState } from "react";

export type Problem = { label: string; title: string; when: string; part: string; why: string; urgent: boolean; happened: string[]; do: string[]; actions: number[]; node: string };
export type Action = {
  id: number; t: number; agent: string; session: string; lane: string; did: string; with: string; action: string; folder: string;
  outcome: string; marked: boolean; why: string[]; programs: string[]; sites: string[];
};
export type Node = { id: string; name: string; column: number; kind: string; status: string; on: boolean; facts: [string, string][] };
export type Change = { when: string; mark: string; text: string; detail: string };
export type Blind = { name: string; reason: string; partly: boolean };
export type Data = {
  made: number; paused: string; scan: string; older: number; complete: number;
  problems: Problem[]; actions: Action[]; nodes: Node[]; links: [string, string][]; changes: Change[]; blind: Blind[];
};

// Others wrote the names and commands in the data. React only ever shows them
// as text, and characters that change how a text reads are written out.
const unsafe = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g;
const visible = (s: string) => s.replace(unsafe, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));

function parse(text: string): Data {
  const d = JSON.parse(text, (_, v) => (typeof v === "string" ? visible(v) : v));
  for (const k of ["problems", "actions", "nodes", "links", "changes", "blind"]) d[k] ??= [];
  for (const p of d.problems) for (const k of ["happened", "do", "actions"]) p[k] ??= [];
  for (const a of d.actions) for (const k of ["why", "programs", "sites"]) a[k] ??= [];
  for (const n of d.nodes) n.facts ??= [];
  return d;
}

// The key works once. The token that it gives stays in this tab.
async function token(): Promise<string> {
  const key = new URLSearchParams(location.hash.slice(1)).get("key");
  if (key) {
    history.replaceState(null, "", "/");
    const r = await fetch("/api/login", { method: "POST", body: JSON.stringify({ key }) });
    if (r.ok) sessionStorage.setItem("token", (await r.json()).token);
  }
  return sessionStorage.getItem("token") ?? "";
}
const ready = token();

// Stops all agents, or lets them go on. The next load shows it.
export async function setPaused(paused: boolean): Promise<string> {
  try {
    const r = await fetch("/api/pause", { method: "POST", headers: { Authorization: "Bearer " + (await ready) }, body: JSON.stringify({ paused }) });
    return r.ok ? "" : visible(await r.text());
  } catch {
    return "Thrianta does not answer. In a terminal, run: thrianta " + (paused ? "pause" : "resume");
  }
}

export type State = { data?: Data; problem?: "locked" | "stopped" | "failed"; message?: string };

export function useData(): State {
  const [state, setState] = useState<State>({});
  const tag = useRef("");
  useEffect(() => {
    let timer = 0, ended = false;
    const load = async () => {
      let again = true;
      try {
        const r = await fetch("/api/data", { headers: { Authorization: "Bearer " + (await ready), "If-None-Match": tag.current } });
        if (ended) return;
        if (r.status === 401) { again = false; setState({ problem: "locked" }); }
        else if (r.status === 304) setState((s) => (s.problem ? { data: s.data } : s));
        else if (!r.ok) { const message = visible(await r.text()); setState((s) => ({ data: s.data, problem: "failed", message })); }
        else { const text = await r.text(); if (ended) return; tag.current = r.headers.get("ETag") ?? ""; setState({ data: parse(text) }); }
      } catch {
        if (!ended) setState((s) => ({ data: s.data, problem: "stopped" }));
      }
      if (again && !ended) timer = window.setTimeout(load, 3000);
    };
    load();
    return () => { ended = true; clearTimeout(timer); };
  }, []);
  return state;
}

// ---- What the pages have in common

export type Status = "normal" | "asked" | "failed" | "stopped";
export const statuses: Record<Status, { name: string; about: string; color: string }> = {
  normal: { name: "Ran normally", about: "Nothing looked risky.", color: "var(--normal)" },
  asked: { name: "Asked or warned", about: "Thrianta asked you first, or warned about it.", color: "var(--asked)" },
  failed: { name: "Ended with an error", about: "The action itself did not work.", color: "var(--failed)" },
  stopped: { name: "Did not run", about: "Refused, still waiting, or the result is not known.", color: "var(--stopped)" },
};
export const statusOf = (a: Action): Status =>
  a.marked ? "asked" : a.outcome === "Ended with an error" ? "failed" : a.outcome === "Ran" ? "normal" : "stopped";

const format = (o: Intl.DateTimeFormatOptions) => {
  const f = new Intl.DateTimeFormat("en-US", { hourCycle: "h23", ...o });
  return (t: number) => f.format(t * 1000);
};
export const time = format({ month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
export const exact = format({ weekday: "short", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
export const clock = format({ hour: "2-digit", minute: "2-digit" });
export const day = format({ month: "short", day: "numeric" });
export const number = (n: number) => n.toLocaleString("en-US");
export const count = (n: number, one: string, many = one + "s") => number(n) + " " + (n === 1 ? one : many);

export function top(list: Action[], of: (a: Action) => string[]): { name: string; all: number; asked: number }[] {
  const m = new Map<string, { name: string; all: number; asked: number }>();
  for (const a of list) for (const name of of(a)) {
    const x = m.get(name) ?? { name, all: 0, asked: 0 };
    x.all++;
    if (a.marked) x.asked++;
    m.set(name, x);
  }
  return [...m.values()].sort((x, y) => y.all - x.all || x.name.localeCompare(y.name));
}

// ---- The address says what is shown, so that "back" works

export type Params = Record<string, string | undefined>;
export type Go = (page?: string, change?: Params, replace?: boolean) => void;
const readHash = () => {
  const [page, query] = location.hash.replace(/^#\/?/, "").split("?");
  return { page: page || "start", params: Object.fromEntries([...new URLSearchParams(query)].map(([k, v]) => [k, visible(v)])) as Params };
};
const kept = ["range", "from", "to", "agent"]; // from page to page

export function useAddress() {
  const [at, setAt] = useState(readHash);
  useEffect(() => {
    const f = () => setAt(readHash());
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  const go: Go = (page, change = {}, replace) => {
    const now = readHash();
    const from = page === undefined ? now.params : Object.fromEntries(kept.map((k) => [k, now.params[k]]));
    const u = new URLSearchParams();
    for (const [k, v] of Object.entries({ ...from, ...change })) if (v) u.set(k, v);
    const s = "#/" + (page ?? now.page) + (u.size ? "?" + u : "");
    if (replace) { history.replaceState(null, "", s); setAt(readHash()); }
    else { location.hash = s; if (page !== undefined) scrollTo(0, 0); }
  };
  return { ...at, go };
}
