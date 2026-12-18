# Sample app (training target, never deploy)

A tiny Express app (JavaScript and TypeScript) written ONLY to test the rules. It is never run;
Semgrep just reads the code.

Every database call that matters ends with a marker comment:

- `// VULN`  : a real IDOR. The tool MUST flag this line.
- `// VULN:sqli` (or nosqli, cmdi, code-injection, path-traversal, ssrf, open-redirect): a real bug of that class.
- `// SAFE` / `// SAFE:<class>` : not a bug of that class.
- `// SAFE`  : not a bug. Ideally not flagged, or flagged with low confidence.
- `// KNOWN-MISS` : a real bug the tool is known NOT to catch (shows its limits).

`tests/run_tests.py` reads these markers and checks the tool against them.
