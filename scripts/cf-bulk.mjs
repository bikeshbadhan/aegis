// cf 1.1 accepts JSON via --body but treats --file as binary. Run cf in
// this subprocess so secret material never enters OS arguments or a file.
import { readFileSync } from "node:fs";
import { runMain } from "cf";

export function bulkArgs(worker, entries) {
  if (
    !/^[a-z0-9-]+$/.test(worker) ||
    !entries ||
    typeof entries !== "object" ||
    Array.isArray(entries) ||
    !Object.keys(entries).length
  )
    throw Error("Invalid secret batch");
  const secrets = Object.fromEntries(
    Object.entries(entries).map(([name, text]) => {
      if (
        !/^[A-Z][A-Z0-9_]*$/.test(name) ||
        typeof text !== "string" ||
        !text.trim()
      )
        throw Error("Invalid secret");
      return [name, { type: "secret_text", name, text }];
    }),
  );
  return [
    "workers",
    "secrets",
    "bulk-edit",
    "--worker",
    worker,
    "--body",
    JSON.stringify({ secrets }),
  ];
}

if (import.meta.main) {
  try {
    // cf's dry run prints its JSON request body. Only the parent script
    // provides a names-only preview. Never route a preview here.
    if (process.argv.length !== 4 || process.argv[3] !== "--apply")
      throw Error();
    const args = bulkArgs(process.argv[2], JSON.parse(readFileSync(0, "utf8")));
    await runMain(args);
  } catch {
    process.exitCode = 1;
  }
}
