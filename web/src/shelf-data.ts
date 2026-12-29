export type Look = "normal" | "good" | "asked" | "failed";
export type Item = { id: string; name: string; group: string; high: number; look: Look; copies?: number }; // high: 0 to 1; for a box, how far it is open
export type Shelves = { form: "block" | "sheet" | "box"; full: boolean; across: number; groups: { id: string; name: string; rack: boolean; pick: boolean }[]; items: Item[] };

// A long row goes on in a second line. What has no room on the board is only in the
// list. On a full board, only the name of the chosen thing is shown.
export const lines = (n: number, across: number) => Math.max(1, Math.ceil(n / across));
export function shelve(form: Shelves["form"], all: [Shelves["groups"][number], Item[]][]): Shelves {
  const full = all.reduce((n, [, l]) => n + l.length, 0) > 14, across = full ? 6 : 5;
  let room = 7;
  const kept = all.flatMap(([g, l]): typeof all => { if (room < 1) return []; const mine = l.slice(0, Math.min(2, room) * across); room -= lines(mine.length, across); return [[g, mine]]; });
  return { form, full, across, groups: kept.map(([g]) => g), items: kept.flatMap(([, l]) => l) };
}
