// Native Semgrep tests for rules/secrets.yaml

function warnSecrets(req, res, request, ctx, context) {
  // ruleid: hardcoded-secret
  const apiKey = "B7v3pQ8z";
  // ruleid: hardcoded-secret
  let password = "m9P6vr3Yw";
  // ruleid: hardcoded-secret
  var passwd = "B4qwHnm7";
  // ruleid: hardcoded-secret
  configure({ client_secret: "r7W2j4pZ" });
  // ruleid: hardcoded-secret
  config.token = "V7jWz2qL";
  // ruleid: hardcoded-secret
  use("AKIAIOSFODNN7EXAMPLE");
  // ruleid: hardcoded-secret
  use("-----BEGIN RSA PRIVATE KEY-----");
}

function safeSecrets(req, res, request, ctx, context) {
  // ok: hardcoded-secret
  const secret = process.env.SECRET;
  // ok: hardcoded-secret
  let pwd = "short";
  // ok: hardcoded-secret
  var password = "ChangeMe123";
  // ok: hardcoded-secret
  configure({ apiKey: "your_key_here" });
  // ok: hardcoded-secret
  config.token = "prefix-DUMMY-value";
  // ok: hardcoded-secret
  use("AKIAIOSFODNN7EXAMPL");
  // ok: hardcoded-secret
  const tokenCount = "12345678";
}
