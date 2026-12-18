// Billing: Sequelize + raw SQL examples
const router = require('express').Router();
const { protect, requireRole } = require('../middleware');
const { Invoice, Transaction, pool } = require('../models');

// 5. Sequelize findByPk with an id from the URL.
router.get('/invoices/:invoiceId', protect, async (req, res) => {
  const invoice = await Invoice.findByPk(req.params.invoiceId); // VULN
  res.json(invoice);
});

// 6. Sequelize destroy with a where clause built from the URL.
router.delete('/invoices/:id', protect, async (req, res) => {
  await Invoice.destroy({ where: { id: req.params.id } }); // VULN
  res.status(204).end();
});

// 7. Account id destructured from the body.
router.post('/transactions/search', protect, async (req, res) => {
  const { accountId } = req.body;
  const rows = await Transaction.findAll({ where: { accountId } }); // VULN
  res.json(rows);
});

// 8. Raw SQL with a parameter (no SQL injection, still IDOR).
router.get('/documents/:id', protect, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM documents WHERE id = $1', [req.params.id]); // VULN
  res.json(rows[0]);
});

// S4. Safe: scoped by the session.
router.get('/receipts/:id', protect, async (req, res) => {
  const r = await Invoice.findOne({ where: { id: req.params.id, UserId: req.session.userId } }); // SAFE
  res.json(r);
});

// S5. Safe: admin-only route, admins may read every invoice.
router.get('/admin/invoices/:id', protect, requireRole('admin'), async (req, res) => {
  res.json(await Invoice.findByPk(req.params.id)); // SAFE
});

// S6. Safe: SQL scoped to the user.
router.get('/statements/:id', protect, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM statements WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]); // SAFE
  res.json(rows[0]);
});

module.exports = router;
