import { getFlag } from "../lib/flags";
import { flags } from "../prisma/flags";

// Never the key file of this install: the export would be a player's answers.
if (!process.env.CTF_KEY?.trim()) {
  console.error(
    "CTF_KEY is not set. Run CTF_KEY=<key> npm run -s ctf:flags with the key the install was started with (generate one with npm run ctf:key)."
  );
  process.exit(1);
}

try {
  const rows = flags.map(({ slug }) => `${slug},${getFlag(slug)}`);
  console.log(["slug,flag", ...rows].join("\n"));
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
}
