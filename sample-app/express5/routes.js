const router = require('express').Router();

router.get('/lookup', async (req, res) => {
  res.json(await Model.find({ name: req.query.name }));
});

module.exports = router;
