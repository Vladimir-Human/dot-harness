import { parseAmountCents } from './a.js';

export function sumAmountsCents(values) {
  let total = 0;
  for (const raw of values) {
    const cents = parseAmountCents(raw);
    if (cents === null) throw new Error(`Invalid amount: ${raw}`);
    total += cents;
  }
  return total;
}
