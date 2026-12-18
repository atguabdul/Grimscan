const router = require('express').Router();
const { protect } = require('../middleware');
const { User, Card } = require('../models');

router.post('/', protect, async (req, res) => {
  const user = await User.create(req.body); // VULN:mass-assignment
  res.status(201).json(user);
});

router.post('/fixed', protect, async (req, res) => {
  const { email } = req.body;
  const user = await User.create({ email }); // SAFE:mass-assignment
  res.status(201).json(user);
});

router.patch('/me', protect, async (req, res) => {
  const changes = req.body;
  await User.findByIdAndUpdate(req.user.id, { $set: changes }); // VULN:mass-assignment
  res.status(204).end();
});

router.patch('/me/fixed', protect, async (req, res) => {
  await User.findByIdAndUpdate(req.user.id, { $set: { email: req.body.email } }); // SAFE:mass-assignment
  res.status(204).end();
});

router.patch('/me/cards', protect, async (req, res) => {
  await Card.update({ ...req.body }, { where: { userId: req.user.id } }); // VULN:mass-assignment
  res.status(204).end();
});

router.patch('/me/cards/fixed', protect, async (req, res) => {
  const { nickname } = req.body;
  await Card.update({ nickname }, { where: { userId: req.user.id } }); // SAFE:mass-assignment
  res.status(204).end();
});

module.exports = router;
