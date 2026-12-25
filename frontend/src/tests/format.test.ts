import { expect, test } from "vitest";
import { device } from "../components/format";

const chrome = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/140.0 Safari/537.36";

test.each([
  [chrome, "Chrome on Windows"],
  [`${chrome} Edg/140.0`, "Edge on Windows"],
  ["Mozilla/5.0 (iPhone; CPU iPhone OS 18 like Mac OS X) Version/18 Safari/604", "Safari on iOS"],
  ["curl/8.0", "curl/8.0"],
  ["", "Unknown device"],
])("%s", (agent, expected) => expect(device(agent)).toBe(expected));
