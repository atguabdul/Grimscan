const express = require('express');
const { Order } = require('../models');
const router = express.Router();
router.post('/close/:id', async (req, res) => { // SAFE:missing-auth
  const order = await Order.findByIdAndUpdate(req.params.id, { closed: true });
  res.json(order);
});
module.exports = router;
