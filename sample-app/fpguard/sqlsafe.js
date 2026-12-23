const express = require('express');
const { prisma, db } = require('../models');
const { protect } = require('./guards');
const router = express.Router();

router.get('/report', protect, async (req, res) => {
  const rows = await prisma.$queryRaw`SELECT * FROM notes WHERE kind = ${req.query.kind}`; // SAFE:sqli
  res.json(rows);
});
router.get('/report-open', protect, async (req, res) => {
  const rows = await db.raw(`SELECT * FROM notes WHERE kind = '${req.query.kind}'`); // VULN:sqli
  res.json(rows);
});

module.exports = router;
