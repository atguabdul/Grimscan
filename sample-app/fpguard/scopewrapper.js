const express = require('express');
const { Note, pool } = require('../models');
const { protect, scopedRead, requireScope } = require('./guards');
const router = express.Router();

router.get('/ledger/:id', protect, async (req, res) => {
  const row = await scopedRead(pool, req, async (scope) =>
    Note.findOne({ _id: req.params.id, owner: scope.userId })); // SAFE:idor
  res.json(row);
});
router.get('/ledger-open/:id', protect, async (req, res) => {
  const row = await Note.findById(req.params.id); // VULN:idor
  res.json(row);
});

router.put('/ledger/:id', protect, async (req, res) => {
  const scope = requireScope(req);
  const row = await Note.findOneAndUpdate({ _id: req.params.id, owner: scope.userId }, req.body); // SAFE:idor
  res.json(row);
});

module.exports = router;
