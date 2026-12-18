// Orders: Mongoose examples
const router = require('express').Router();
const { protect, isOwner } = require('../middleware');
const { Order, Note } = require('../models');

// 1. Classic IDOR: logged in, but any order id works.
router.get('/:id', protect, async (req, res) => {
  const order = await Order.findById(req.params.id); // VULN
  res.json(order);
});

// 2. Same bug on an update, id destructured first.
router.put('/:id', protect, async (req, res) => {
  const { id } = req.params;
  const order = await Order.findByIdAndUpdate(id, req.body, { new: true }); // VULN
  res.json(order);
});

// 3. Delete through an intermediate variable.
router.delete('/:id', protect, async (req, res) => {
  const orderId = req.params.id;
  await Order.findByIdAndDelete(orderId); // VULN
  res.status(204).end();
});

// 4. Owner taken from the query string: looks safe, is not.
router.get('/', protect, async (req, res) => {
  const list = await Order.find({ owner: req.query.userId }); // VULN
  res.json(list);
});

// S1. Safe: the query itself is scoped to the logged-in user.
router.get('/mine/:id', protect, async (req, res) => {
  const { id } = req.params;
  const order = await Order.findOne({ _id: id, owner: req.user.id }); // SAFE
  if (!order) return res.status(404).end();
  res.json(order);
});

// S2. Safe: fetched by id, then owner compared with req.user before use.
router.get('/notes/:id', protect, async (req, res) => {
  const note = await Note.findById(req.params.id); // SAFE
  if (!note || note.owner !== req.user.id) return res.status(404).end();
  res.json(note);
});

// S3. Safe: list of my own orders, nothing from the request.
router.get('/me/all', protect, async (req, res) => {
  res.json(await Order.find({ owner: req.user.id })); // SAFE
});

module.exports = router;
