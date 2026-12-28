export type Look = "normal" | "good" | "asked" | "failed";
export type Item = { id: string; name: string; group: string; high: number; look: Look; copies?: number }; // high: 0 to 1
export type Shelves = { form: "block" | "sheet"; groups: { id: string; name: string; rack: boolean; pick: boolean }[]; items: Item[] };

// A long row goes on in a second line. What has no room on the board is only in the list.
export const across = 5, lines = (n: number) => Math.max(1, Math.ceil(n / across));
export function shelve(form: Shelves["form"], all: [Shelves["groups"][number], Item[]][]): Shelves {
  let room = 6;
  const kept = all.flatMap(([g, l]): typeof all => { const mine = l.slice(0, Math.min(2, room) * across); if (room < 1) return []; room -= lines(mine.length); return [[g, mine]]; });
  return { form, groups: kept.map(([g]) => g), items: kept.flatMap(([, l]) => l) };
}
