import { writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
try {
  writeFileSync(
    ".dev.vars",
    'AEGIS_TOKEN="' + randomBytes(32).toString("hex") + '"\n',
    { flag: "wx", mode: 0o600 },
  );
  console.log(
    "Created .dev.vars with a random local token. Add optional provider keys there.",
  );
} catch (e) {
  if (e.code !== "EEXIST") throw e;
  console.log("Kept your existing .dev.vars.");
}
