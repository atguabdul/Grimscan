// Native Semgrep tests for rules/ssti.yaml

function warnSsti(req, res, request, ctx, context) {
  // ruleid: ssti-user-input-as-template
  Handlebars.compile(req.body.template);
  // ruleid: ssti-user-input-as-template
  pug.compile(request.query.page);
  // ruleid: ssti-user-input-as-template
  ejs.render(ctx.query.text, {});
  // ruleid: ssti-user-input-as-template
  nunjucks.renderString(context.request.body.text, {});
  // ruleid: ssti-user-input-as-template
  res.render(req.params.view, {});
}

function safeSsti(req, res, request, ctx, context) {
  // ok: ssti-user-input-as-template
  Handlebars.compile("Hello {{name}}");
  // ok: ssti-user-input-as-template
  ejs.render("<%= name %>", req.body);
  // ok: ssti-user-input-as-template
  nunjucks.renderString("Hello {{name}}", ctx.query);
  // ok: ssti-user-input-as-template
  res.render("home", req.query);
}
