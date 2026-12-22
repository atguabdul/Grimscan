// Native Semgrep tests for rules/xss.yaml

function warnXss(req, res, request, ctx, context) {
  // ruleid: xss-request-reflected-in-response
  res.send(req.query.name);
  // ruleid: xss-request-reflected-in-response
  res.send(`<b>${req.query.x}</b>`);
  // ruleid: xss-request-reflected-in-response
  res.write(ctx.request.body.text, "utf8");
  // ruleid: xss-request-reflected-in-response
  res.end(request.params.id);
}

function safeXss(req, res, request, ctx, context) {
  // ok: xss-request-reflected-in-response
  res.send(escapeHtml(req.query.name));
  // ok: xss-request-reflected-in-response
  res.write(DOMPurify.sanitize(ctx.query.html));
  // ok: xss-request-reflected-in-response
  res.json(req.body);
  // ok: xss-request-reflected-in-response
  res.end("done", request.query.encoding);
}

async function proxyResponse(req, res) {
  const r = await axios.get(req.query.url);
  // ok: xss-request-reflected-in-response
  res.send(r.data);
}
