// Native Semgrep rule tests. Run:  semgrep --test --config rules/idor-express.yaml tests/rules/
// "ruleid: X" = the NEXT line must be flagged by rule X.
// "ok: X"     = the NEXT line must NOT be flagged by rule X.

// ---- rule 1: id from request reaches a DB call -----------------------------
router.get('/a/:id', protect, async (req, res) => {
  // ruleid: idor-id-from-request-reaches-db-query
  res.json(await Order.findById(req.params.id));
});

router.get('/b/:id', protect, async (req, res) => {
  const { id } = req.params;
  const copy = id;
  // ruleid: idor-id-from-request-reaches-db-query
  res.json(await Invoice.findByPk(copy));
});

router.get('/c/:id', protect, async (req, res) => {
  // ruleid: idor-id-from-request-reaches-db-query
  res.json(await prisma.note.findUnique({ where: { id: Number(req.params.id) } }));
});

router.get('/d/:id', protect, async (req, res) => {
  // ruleid: idor-id-from-request-reaches-db-query
  res.json(await knex('files').where({ id: req.params.id }).first());
});

router.get('/e/:id', protect, async (req, res) => {
  // ruleid: idor-id-from-request-reaches-db-query
  res.json(await pool.query('SELECT * FROM t WHERE id = $1', [req.params.id]));
});

router.get('/f/:id', protect, async (req, res) => {
  // ok: idor-id-from-request-reaches-db-query
  res.json(await Order.findOne({ _id: req.params.id, owner: req.user._id }));
});

router.get('/g/:id', protect, async (req, res) => {
  // ok: idor-id-from-request-reaches-db-query
  res.json(await Doc.findOne({ where: { id: req.params.id, userId: req.session.userId } }));
});

router.get('/h/:id', protect, async (req, res) => {
  // ok: idor-id-from-request-reaches-db-query
  res.json(await Project.findOne({ _id: req.params.id }).where('owner').equals(req.user.id));
});

router.get('/i/:id', (req, res) => {
  // ok: idor-id-from-request-reaches-db-query
  res.json(cache.get(req.params.id));
});

router.get('/j/:id', (req, res) => {
  // ok: idor-id-from-request-reaches-db-query
  res.json(res.find(req.params.id));
});

router.get('/k', protect, async (req, res) => {
  // ok: idor-id-from-request-reaches-db-query
  res.json(await Order.find({ owner: req.user.id }));
});

// ---- rule 2: owner id comes from the client ---------------------------------
router.get('/l', protect, async (req, res) => {
  // ruleid: idor-id-from-request-reaches-db-query, idor-owner-id-from-client
  res.json(await Order.find({ owner: req.query.userId }));
});

router.post('/m', protect, async (req, res) => {
  const { accountId } = req.body;
  // ruleid: idor-id-from-request-reaches-db-query, idor-owner-id-from-client
  res.json(await Tx.findAll({ where: { accountId } }));
});

router.get('/n', protect, async (req, res) => {
  const { status } = req.query;
  // ok: idor-id-from-request-reaches-db-query, idor-owner-id-from-client
  res.json(await Order.find({ owner: req.user.id, status }));
});

async function koaHandler(context) {
  // ruleid: idor-id-from-request-reaches-db-query
  await Order.findById(context.params.id);
  // ok: idor-id-from-request-reaches-db-query
  await Order.findById(context.body.id);
}
