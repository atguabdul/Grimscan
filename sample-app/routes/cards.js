// Payment cards: raw SQL and Sequelize writes.
const router = require('express').Router();
const { protect } = require('../middleware');
const { Card, pool, sequelize } = require('../models');
const orderService = require('../services/orderService');

// 16. String-built SQL: IDOR (and SQL injection too).
router.get('/cards/:id', protect, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM cards WHERE id = ' + req.params.id); // VULN
  res.json(rows[0]);
});

// 17. Sequelize update with a where built from the URL.
router.put('/cards/:id', protect, async (req, res) => {
  await Card.update({ nickname: req.body.nickname }, { where: { id: req.params.id } }); // VULN
  res.status(204).end();
});

// 18. The DB call hides in a helper in another file.
// Semgrep (free version) follows data inside ONE function, so this one is
// missed on purpose: it shows the tool's main blind spot.
router.get('/orders/:id/receipt', protect, async (req, res) => {
  res.json(await orderService.getById(req.params.id)); // KNOWN-MISS
});

// S15. Safe: user id passed explicitly to the helper, which filters on it.
router.get('/orders/:id/status', protect, async (req, res) => {
  res.json(await orderService.getForUser(req.params.id, req.user.id)); // SAFE
});

// S16. Safe: SQL template scoped by the user.
router.delete('/cards/:id', protect, async (req, res) => {
  await sequelize.query('DELETE FROM cards WHERE id = :id AND user_id = :uid', {
    replacements: { id: req.params.id, uid: req.user.id }, // SAFE
  });
  res.status(204).end();
});

module.exports = router;
