import type { Action, Data, Node, Problem } from "./data";

export const work = ["Commands", "Reading files", "Changing files", "Web", "Connected servers", "Other tools"];
const most = 5; // agents on the board

// Those that worked or run come first: there is not room for all.
export function onBoard(data: Data, actions: Action[]): Node[] {
  const did = (n: Node) => actions.filter((a) => a.agent === n.name).length;
  return data.nodes.filter((n) => n.column === 0 && (n.kind !== "Other program" || did(n) > 0)).map((n) => ({ n, d: did(n) })).sort((a, b) => b.d - a.d || Number(b.n.on) - Number(a.n.on) || Number(b.n.kind === "Agent") - Number(a.n.kind === "Agent")).slice(0, most).map((x) => x.n);
}

export const gate = "Thrianta"; // the part of the picture that stands for Thrianta itself
export const problemsOf = (data: Data, n: Node): Problem[] => data.problems.filter((p) => p.node === n.id || p.title.startsWith(n.name + " ") || p.title.endsWith(" " + n.name));
