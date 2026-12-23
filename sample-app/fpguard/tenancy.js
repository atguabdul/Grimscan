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

router.get('/invoices', protect, async (req, res) => {
  const rows = await Invoice.findAll({ where: branchFilter(req.user) }); // SAFE:idor
  res.json(rows);
});
router.get('/invoices-open/:id', protect, async (req, res) => {
  const row = await Invoice.findByPk(req.params.id); // VULN:idor
  res.json(row);
});

module.exports = router;
