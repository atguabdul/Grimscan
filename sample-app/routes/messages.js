// Messages: Prisma + Knex examples (TypeScript-style code in JS)
const router = require('express').Router();
const { protect } = require('../middleware');
const { prisma, db } = require('../models');

// 9. Prisma findUnique by id.
router.get('/:id', protect, async (req, res) => {
  const msg = await prisma.message.findUnique({ where: { id: Number(req.params.id) } }); // VULN
  res.json(msg);
});

// 10. Knex where({ id }).
router.get('/addresses/:id', protect, async (req, res) => {
  const addr = await db('addresses').where({ id: req.params.id }).first(); // VULN
  res.json(addr);
});

// S7. Safe: Prisma findFirst scoped to the user.
router.delete('/:id', protect, async (req, res) => {
  const id = Number(req.params.id);
  const r = await prisma.message.deleteMany({ where: { id, authorId: req.user.id } }); // SAFE
  res.json({ deleted: r.count });
});

// S8. Safe: Knex scoped to the user.
router.get('/addresses/mine/:id', protect, async (req, res) => {
  res.json(await db('addresses').where({ id: req.params.id, user_id: req.user.id }).first()); // SAFE
});

module.exports = router;
