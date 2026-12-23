const express = require('express');
const { Order } = require('../models');
const { requireUser } = require('./guards');
const router = express.Router();

router.post('/sync', async (req, res) => { // SAFE:missing-auth
  if (!(await requireUser(req, res))) return;
  const order = await Order.create(req.body);
  res.json(order);
});
router.post('/sync-open', async (req, res) => { // VULN:missing-auth
  const order = await Order.create(req.body);
  res.json(order);
});

module.exports = router;
