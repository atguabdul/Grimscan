// Native Semgrep tests for rules/files-and-requests.yaml
const fs = require('fs');
const path = require('path');

router.get('/file', (req, res) => {
  // ruleid: path-traversal-request-in-file-path
  res.sendFile(path.join(__dirname, 'uploads', req.query.name));
  // ruleid: path-traversal-request-in-file-path
  fs.readFile('uploads/' + req.params.file, () => {});
  // ruleid: path-traversal-request-in-file-path
  fs.unlinkSync(path.resolve('data', req.body.path));
  // ok: path-traversal-request-in-file-path
  res.sendFile(req.query.name, { root: path.join(__dirname, 'uploads') });
  // ok: path-traversal-request-in-file-path
  res.download(path.join('uploads', path.basename(req.query.name)));
  // ok: path-traversal-request-in-file-path
  fs.readFile(path.join(__dirname, 'static', 'help.txt'), () => {});
});

router.post('/preview', async (req, res) => {
  // ruleid: ssrf-request-controls-fetched-url
  const r = await axios.get(req.body.url);
  // ruleid: ssrf-request-controls-fetched-url
  await fetch(req.query.target);
  const { webhook } = req.body;
  // ruleid: ssrf-request-controls-fetched-url
  await got.post(webhook, { json: {} });
  // ok: ssrf-request-controls-fetched-url
  await fetch('https://api.example.com/status');
  // ok: ssrf-request-controls-fetched-url
  await axios.get('https://api.example.com/items/' + req.query.id);
  // ok: ssrf-request-controls-fetched-url
  await fetch(`https://api.example.com/u/${Number(req.params.n)}`);
  // ruleid: ssrf-request-controls-fetched-url
  await fetch('https://' + req.query.host + '/x');
});

router.get('/go', (req, res) => {
  // ruleid: open-redirect-request-controls-location
  res.redirect(req.query.next);
  // ruleid: open-redirect-request-controls-location
  res.redirect(302, req.body.returnTo);
  // ok: open-redirect-request-controls-location
  res.redirect('/app/' + req.query.page);
  // ok: open-redirect-request-controls-location
  res.redirect('/dashboard');
});

async function koaHandler(ctx) {
  // ruleid: path-traversal-request-in-file-path
  fs.readFile('uploads/' + ctx.params.file, () => {});
  // ok: path-traversal-request-in-file-path
  fs.readFile('uploads/' + ctx.body.file, () => {});
  // ruleid: ssrf-request-controls-fetched-url
  await fetch(ctx.request.body.url);
  // ok: ssrf-request-controls-fetched-url
  await fetch(ctx.body.url);
  // ruleid: open-redirect-request-controls-location
  ctx.redirect(ctx.query.next);
  // ok: open-redirect-request-controls-location
  ctx.redirect(ctx.body.next);
}
