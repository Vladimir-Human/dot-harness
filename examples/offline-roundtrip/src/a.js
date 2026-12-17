export function parseAmountCents(raw) {
  const cleaned = String(raw ?? '').trim().replace(/,/g, '.');
  const match = /^(\d+)(?:\.(\d{1,2}))?$/.exec(cleaned);
  if (!match) return null;
  const whole = Number(match[1]);
  const frac = (match[2] || '').padEnd(2, '0');
  return whole * 100 + Number(frac);
}
