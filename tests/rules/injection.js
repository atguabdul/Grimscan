// Native Semgrep tests for rules/injection.yaml
const { exec, execFile, spawn } = require('child_process');
const cp = require('child_process');

router.get('/sql1', async (req, res) => {
  // ruleid: sqli-query-built-from-request
  await db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");
  // ruleid: sqli-query-built-from-request
  await sequelize.query(`SELECT * FROM t ORDER BY ${req.query.sort}`);
  const q = 'DELETE FROM notes WHERE id = ' + req.params.id;
  // ruleid: sqli-query-built-from-request
  await pool.query(q);
  // ruleid: sqli-query-built-from-request
  await knex('t').whereRaw('name = ' + req.body.name);
  // ok: sqli-query-built-from-request
  await db.query('SELECT * FROM users WHERE name = ?', [req.query.name]);
  // ok: sqli-query-built-from-request
  await db.query('SELECT * FROM t WHERE id = ' + parseInt(req.query.id, 10));
  // ok: sqli-query-built-from-request
  await axios.get('https://x.example/' + req.query.p);
});

router.post('/login', async (req, res) => {
  // ruleid: nosqli-request-value-in-mongo-filter
  const u = await User.findOne({ email: req.body.email, password: req.body.password });
  // ruleid: nosqli-request-value-in-mongo-filter
  const list = await Product.find(req.query);
  const { token } = req.body;
  // ruleid: nosqli-request-value-in-mongo-filter
  await Reset.findOne({ token });
  // ok: nosqli-request-value-in-mongo-filter
  await User.findOne({ email: String(req.body.email) });
  // ok: nosqli-request-value-in-mongo-filter
  await User.findOne({ username: req.params.name });
  // ok: nosqli-request-value-in-mongo-filter
  await Invoice.findOne({ where: { email: req.body.email } });
  // ok: nosqli-request-value-in-mongo-filter
  await User.findOne({ email: req.body.email.toLowerCase() });
});

router.get('/cmd', (req, res) => {
  // ruleid: cmdi-request-in-shell-command
  exec('ping -c 1 ' + req.query.host);
  // ruleid: cmdi-request-in-shell-command
  cp.execSync(`convert ${req.body.file} out.png`);
  // ruleid: cmdi-request-in-shell-command
  spawn('tar -xf ' + req.query.f, { shell: true });
  // ok: cmdi-request-in-shell-command
  execFile('ping', ['-c', '1', req.query.host]);
  // ok: cmdi-request-in-shell-command
  spawn('ping', ['-c', '1', req.query.host]);
  // ok: cmdi-request-in-shell-command
  /x/.exec(req.query.y);
});

router.post('/calc', (req, res) => {
  // ruleid: code-injection-eval-or-template
  res.json(eval(req.body.expr));
  // ruleid: code-injection-eval-or-template
  res.send(ejs.render(req.body.template, {}));
  // ruleid: code-injection-eval-or-template
  vm.runInNewContext(req.query.code, {});
  // ok: code-injection-eval-or-template
  setTimeout(() => res.end(), Number(req.query.ms));
  // ok: code-injection-eval-or-template
  res.send(ejs.render('<p><%= name %></p>', { name: req.body.name }));
});

router.get('/page', (req, res) => {
  // ruleid: code-injection-render-with-request-object
  res.render('page', req.query);
  // ok: code-injection-render-with-request-object
  res.render('page', { name: req.query.name });
});

router.post('/lists', async (req, res) => {
  const ids = req.body.ids;
  const cols = Object.keys(req.body);
  // ok: sqli-query-built-from-request
  await db.query(`SELECT * FROM t WHERE id IN (${ids.map(() => '?').join(',')})`, ids);
  const assignments = cols.map((c) => `${c} = ?`).join(', ');
  // column names taken from request keys are injectable: {"x = 1, role = 'admin' --": 1}
  // ruleid: sqli-query-built-from-request
  await db.query(`UPDATE t SET ${assignments}`);
  // ruleid: sqli-query-built-from-request
  await db.query(`UPDATE t SET ${cols.map(c => `${c} = @${c}`).join(', ')}`);
  // ok: sqli-query-built-from-request
  await db.query(`SELECT * FROM t WHERE id IN (${req.body.ids.map(id => '?').join(', ')})`, req.body.ids);
  // ruleid: sqli-query-built-from-request
  await db.query(`UPDATE t SET ${assignments} WHERE id = ${req.query.id}`);
});

async function koaHandler(ctx) {
  // ruleid: sqli-query-built-from-request
  await db.query('SELECT * FROM orders WHERE id = ' + ctx.params.id);
  // ok: sqli-query-built-from-request
  await db.query('SELECT * FROM orders WHERE id = ' + ctx.body.id);
  // ruleid: nosqli-request-value-in-mongo-filter
  await User.findOne({ email: ctx.request.body.email });
  // ok: nosqli-request-value-in-mongo-filter
  await User.findOne({ email: ctx.body.email });
  // ruleid: cmdi-request-in-shell-command
  exec('ping ' + ctx.query.host);
  // ok: cmdi-request-in-shell-command
  exec('ping ' + ctx.body.host);
  // ruleid: code-injection-eval-or-template
  eval(ctx.request.body.expr);
  // ok: code-injection-eval-or-template
  eval(ctx.body.expr);
}
