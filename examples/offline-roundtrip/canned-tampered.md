checked: src/a.js
not checked: src/b.js

| ID | Priority | File:Lines | SHA256 | Title |
|---|---|---|---|---|
| F1 | P0 | `src/a.js:999` | `deadbeef1234` | Fabricated out-of-range line and wrong hash |

```json
{
  "findings": [
    {
      "priority": "P0",
      "category": "correctness",
      "file": "src/a.js",
      "lines": "999",
      "sha256": "deadbeef1234",
      "title": "Fabricated out-of-range line and wrong hash",
      "scenario": "Line 999 does not exist in src/a.js and hash does not match manifest.",
      "evidence": "fabricated",
      "fix": "n/a",
      "confidence": 99
    }
  ]
}
```
<!-- END_OF_REPORT -->
