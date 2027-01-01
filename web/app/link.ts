import { useSyncExternalStore } from "react";

// What the windows of the app show, and what a person can do in them. All of
// it comes from the backend. The windows decide nothing and keep nothing.
export type Answer = "deny" | "once" | "task";
export type Question = {
  id: string; agent: string; project: string; title: string; what: string; kind: "file" | "host" | "program";
  why: string; rule: string; model: string; once: string; task: string; // without a task, a yes is for one time only
  before: { what: string; about: string }[];
  ends: number; // when it is denied, in milliseconds since 1970
};
export type Task = { text: string; agent: string; project: string; status: "running" | "paused" | "ready"; since: number; files: number; flagged: number; allowed: number };
// Changes of a sandbox that has ended, and what they are, once somebody looks.
export type Ready = { id: string; project: string };
export type Change = { path: string; what: "added" | "changed" | "deleted"; note: string; why: string[]; before: string | null; after: string | null };
export type Review = { number: number; refused: string; about: [string, string][]; whole: string; outside: string; new_packages: string[]; other_packages: string[]; notes: string[]; left_out: [string, number][]; changes: Change[] };
// An agent in a sandbox. It stays for a while after it has ended (0: it runs).
export type Run = { id: string; agent: string; project: string; since: number; ended: number; paused: string };
// Only a call and its end are what the agent says. All others are seen from outside.
export type Entry = { n: number; at: number; kind: "call" | "end" | "file" | "program" | "host" | "question" | "note" | "other"; what: string; refused: boolean; call: string };
export type LivePage = { entries: Entry[]; counts: { reads: number; files: number; programs: number; hosts: number; refused: number }; late: boolean; ended: boolean };
// Whether the log of the sandbox is as it was written.
export type LogCheck = { state: "good" | "changed" | "unknown"; why: string; records: number; signed: number; key: string; at: number };
// An MCP server, as internal/cli/dashboardservers.go describes it.
export type Server = {
  id: string; name: string; agents: string[]; state: "malware" | "changed" | "new" | "approved"; guarded: boolean; approved: number; main: string; extension: boolean; remote: boolean; unknown: string;
  malware: string[]; changes: string[]; notes: string[]; packages: { name: string; version: string; type: string; bad: boolean; scripts: string[]; planned: boolean }[];
};
export type Servers = { guard: string; checked: number; servers: Server[] };
export type View = { task: Task | null; questions: Question[]; ready: Ready[]; runs: Run[]; log: LogCheck | null };
export type Screen = "home" | "live" | "question" | "review" | "log";

export const show = (s: Screen) => { location.hash = "#/" + s; };

export type Backend = {
  listen(show: (v: View) => void): void;
  // With the id: an answer never goes to another question than the one that was shown.
  answer(id: string, how: Answer): void;
  open(screen: Screen): void; // brings the main window to the front
  resize(width: number, height: number): void; // of the island
  // Whether the app starts with the login, after a change if there is one. Null if it cannot.
  login(on?: boolean): Promise<boolean | null>;
  look(id: string): Promise<Review>;
  // With the number of the review: only what is on the screen is applied. Gives how many.
  apply(id: string, number: number): Promise<number>;
  discard(id: string): Promise<unknown>;
  live(id: string, after: number): Promise<LivePage>; // the entries after that number
  end(id: string): Promise<unknown>;
  resume(id: string): Promise<unknown>;
  servers(): Promise<Servers>; // reads all their files
  checkLog(): Promise<unknown>; // the answer comes with the next view
};

export const waitFor = 120_000; // a question that nobody answers is denied
export const nothing: View = { task: null, questions: [], ready: [], runs: [], log: null };

// Agents and projects chose many of these texts. React shows them as text only,
// and signs that are invisible or turn the text around are written out. A new
// line stays one: commands and files have them.
const unseen = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu;
export const visible = (s: string) => s.replace(unseen, (c) => c === "\n" ? c : `[U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}]`);
export const cleaned = <T,>(v: T): T =>
  (typeof v === "string" ? visible(v) : Array.isArray(v) ? v.map(cleaned) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, k === "id" ? x : cleaned(x)])) : v) as T;

let view = nothing;
const waiting = new Set<() => void>();
export function follow(b: Backend) {
  b.listen((v) => { view = cleaned(v); for (const f of waiting) f(); });
}
const subscribe = (f: () => void) => { waiting.add(f); return () => waiting.delete(f); };
export const useView = () => useSyncExternalStore(subscribe, () => view);

// What is in the MCP servers. The window asks for it when it opens and each hour, for the
// warning on Home, and the page Servers when somebody looks. Old results stay until there are new ones.
type Looked = { found?: Servers; error: string; busy: boolean };
let looked: Looked = { error: "", busy: false };
const looking = new Set<() => void>(), tell = (l: Looked) => { looked = l; for (const f of looking) f(); };
export async function readServers(b: Backend) {
  if (looked.busy) return;
  tell({ ...looked, busy: true });
  try { tell({ found: await b.servers(), error: "", busy: false }); } catch (e) { tell({ ...looked, error: String(e), busy: false }); }
}
export const useServers = () => useSyncExternalStore((f) => { looking.add(f); return () => looking.delete(f); }, () => looked);

let now = Date.now();
export const useNow = () => useSyncExternalStore((f) => { const t = setInterval(() => { now = Date.now(); f(); }, 250); return () => clearInterval(t); }, () => now);
export const clock = (ms: number) => { const s = Math.max(0, Math.ceil(ms / 1000)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; };
// What the island cannot show completely must not be allowed there.
export const long = (q: Question) => q.what.length > 120 || q.what.split("\n").length > 3 || q.why.length > 110;
export const files = (n: number) => `${n} ${n === 1 ? "file" : "files"}`;
export const result = (t: Task) => `${files(t.files)} changed, ${t.flagged ? `${t.flagged} flagged` : "nothing flagged"}`;
