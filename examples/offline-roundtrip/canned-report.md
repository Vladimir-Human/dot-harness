checked: src/a.js, src/b.js
not checked: runtime performance benchmarks

| ID | Priority | File:Lines | SHA256 | Title |
|---|---|---|---|---|
| F1 | P2 | `src/a.js:5-7` | `85b8170b5943` | Integer overflow for very large digit strings |
| F2 | P2 | `src/b.js:5-8` | `6f41cb2b9761` | Missing guard when values argument is not iterable |

```json
{
  "findings": [
    {
      "priority": "P2",
      "category": "correctness",
      "file": "src/a.js",
      "lines": "5-7",
      "sha256": "85b8170b5943",
      "title": "Integer overflow for very large digit strings",
      "scenario": "Passing a 20-digit integer string exceeds Number.MAX_SAFE_INTEGER when multiplied by 100.",
      "evidence": "const whole = Number(match[1]); return whole * 100 + Number(frac);",
      "fix": "Validate Number.isSafeInteger(result) after combining whole and fractional cents and return null on overflow.",
      "confidence": 92
    },
    {
      "priority": "P2",
      "category": "contract",
      "file": "src/b.js",
      "lines": "5-8",
      "sha256": "6f41cb2b9761",
      "title": "Missing guard when values argument is not iterable",
      "scenario": "Passing null or a plain object throws an uncontextualized TypeError inside the for-of loop.",
      "evidence": "for (const raw of values) {",
      "fix": "Check Array.isArray(values) or iterable protocol before looping and throw a descriptive TypeError.",
      "confidence": 88
    }
  ],
  "execution_meta": {
    "environment": "offline-demo",
    "requested_mode": "direct",
    "delivery": "local-disk",
    "subagents_spawned": 0,
    "blocks_or_fallbacks": [],
    "slices_completed": [1]
  }
}
```
<!-- END_OF_REPORT -->
