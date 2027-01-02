// Nothing can change what all objects have in common (prototype pollution).
// Tauri has "freezePrototype" for that, but then libraries can no longer give an
// object of their own a valueOf or toString, and the window stays empty. Here a
// new value goes to that object, and never to the shared one.
const shared = Object.prototype as unknown as Record<string, unknown>;
for (const key of Object.getOwnPropertyNames(shared)) {
  const old = Object.getOwnPropertyDescriptor(shared, key)!;
  if (!("value" in old)) continue; // __proto__
  Object.defineProperty(shared, key, {
    get: () => old.value,
    set(value) {
      if (this === shared) throw new TypeError("Object.prototype is frozen");
      Object.defineProperty(this, key, { value, writable: true, enumerable: true, configurable: true });
    },
  });
}
Object.freeze(shared);
export {};
