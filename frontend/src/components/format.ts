const DATE = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export const when = (value: string | null) => (value ? DATE.format(new Date(value)) : "never");

const find = (agent: string, names: [RegExp, string][]) =>
  names.find(([pattern]) => pattern.test(agent))?.[1];

/** "Chrome on Windows" from a user agent. Order matters: Edge also says "Chrome". */
export function device(agent: string) {
  const browser = find(agent, [
    [/Edg\//, "Edge"],
    [/Firefox\//, "Firefox"],
    [/Chrome\//, "Chrome"],
    [/Safari\//, "Safari"],
  ]);
  const system = find(agent, [
    [/Windows/, "Windows"],
    [/iPhone|iPad/, "iOS"],
    [/Android/, "Android"],
    [/Mac OS/, "macOS"],
    [/Linux/, "Linux"],
  ]);
  if (!browser) return agent || "Unknown device";
  return system ? `${browser} on ${system}` : browser;
}
