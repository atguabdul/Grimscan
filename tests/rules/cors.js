// Native Semgrep tests for rules/cors.yaml

function warnReflection(req, res, request, ctx, context) {
  // ruleid: cors-reflect-origin-with-credentials
  cors({ origin: true, credentials: true });
  // ruleid: cors-reflect-origin-with-credentials
  cors({ credentials: true, methods: ["GET"], origin: true });
  // ruleid: cors-reflect-origin-with-credentials
  res.header("Access-Control-Allow-Origin", req.headers.origin);
  // ruleid: cors-reflect-origin-with-credentials
  res.setHeader("Access-Control-Allow-Origin", request.headers.origin);
}

function safeReflection(req, res, request, ctx, context) {
  // ok: cors-reflect-origin-with-credentials
  cors({ origin: ["https://app.example.org"], credentials: true });
  // ok: cors-reflect-origin-with-credentials
  cors({ origin: true, credentials: false });
  // ok: cors-reflect-origin-with-credentials
  res.header("Access-Control-Allow-Origin", "https://app.example.org");
}

function warnWildcard(req, res, request, ctx, context) {
  // ruleid: cors-wildcard-with-credentials
  cors({ origin: "*", credentials: true });
  // ruleid: cors-wildcard-with-credentials
  cors({ credentials: true, origin: "*" });
  // ruleid: cors-wildcard-with-credentials
  res.header("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Credentials", "true");
  reply.header("Access-Control-Allow-Credentials", "true");
  // ruleid: cors-wildcard-with-credentials
  reply.header("Access-Control-Allow-Origin", "*");
}

function safeWildcard(req, res, request, ctx, context) {
  // ok: cors-wildcard-with-credentials
  cors({ origin: ["https://app.example.org"], credentials: true });
  // ok: cors-wildcard-with-credentials
  cors({ origin: "*", credentials: false });
  // ok: cors-wildcard-with-credentials
  other.header("Access-Control-Allow-Origin", "*");
}
