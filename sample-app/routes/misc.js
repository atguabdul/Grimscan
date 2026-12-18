// Things that LOOK like IDOR but are fine.
const router = require('express').Router();
const { Product } = require('../models');

// S9. Public catalogue: anyone may read any product. No auth, by design.
router.get('/products/:id', async (req, res) => {
  res.json(await Product.findById(req.params.id)); // SAFE
});

// S10. In-memory array lookup, not a database.
const featured = [{ id: '1', title: 'Welcome' }];
router.get('/featured/:id', (req, res) => {
  res.json(featured.find((f) => f.id === req.params.id)); // SAFE
});

module.exports = router;
