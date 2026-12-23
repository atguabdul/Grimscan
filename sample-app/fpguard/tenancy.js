const express = require('express');
const { Order, Invoice } = require('../models');
const { protect, branchFilter } = require('./guards');
const router = express.Router();

router.get('/orders/:id', protect, async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, owner: req.user.id }); // SAFE:idor
  res.json(order);
});
router.get('/orders-open/:id', protect, async (req, res) => {
  const order = await Order.findById(req.params.id); // VULN:idor
  res.json(order);
});

router.put('/invoices/:id', protect, async (req, res) => {
  const scope = branchFilter(req.user);
  const updated = await Order.findByIdAndUpdate(req.params.id, { ...req.body, branch: scope.branch }); // SAFE:idor
  res.json(updated);
});
router.put('/invoices-open/:id', protect, async (req, res) => {
  const updated = await Order.findByIdAndUpdate(req.params.id, req.body); // VULN:idor
  res.json(updated);
});

module.exports = router;
