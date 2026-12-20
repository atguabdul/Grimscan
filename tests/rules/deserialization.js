// Native Semgrep tests for rules/deserialization.yaml

function warnDeserialization(req, res, request, ctx, context) {
  // ruleid: unsafe-deserialization
  serialize.unserialize(req.body.text);
  // ruleid: unsafe-deserialization
  jsYaml.load(ctx.query.doc);
  // ruleid: unsafe-deserialization
  vm.runInNewContext(request.body.code);
  // ruleid: unsafe-deserialization
  vm.runInContext(req.params.code, sandbox);
  // ruleid: unsafe-deserialization
  cryo.parse(req.body.data);
  // ruleid: unsafe-deserialization
  funcster.deepDeserialize(context.query.data);
}

function safeDeserialization(req, res, request, ctx, context) {
  // ok: unsafe-deserialization
  JSON.parse(req.body.text);
  // ok: unsafe-deserialization
  yaml.safeLoad(ctx.query.doc);
  // ok: unsafe-deserialization
  cache.load(req.params.id);
  // ok: unsafe-deserialization
  vm.runInNewContext("1", req.body);
  // ok: unsafe-deserialization
  serialize.unserialize(trusted);
}
