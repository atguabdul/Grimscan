const router = require('express').Router();
const { protect: requireAuth, protect: adminAuth, protect: checkAuth } = require('../middleware');
const records = new Set();
const save = (req, res) => {
  records.add(req.body.name);
  res.sendStatus(201);
};

// This router has no authentication on either write.
const openRouter = require('express').Router();
openRouter.post('/records', save); // VULN:missing-auth
openRouter.delete('/records', (req, res) => { // VULN:missing-auth
  records.clear();
  res.sendStatus(204);
});
router.use('/open', openRouter);

router.post('/add', requireAuth, save); // SAFE:missing-auth
router.post('/batch', [adminAuth, require('express').json()], save); // SAFE:missing-auth
router.use('/private', (req, res, next) => {
  if (!req.user) return res.sendStatus(401);
  next();
});
router.post('/private/add', save); // SAFE:missing-auth

router.use(checkAuth);
router.post('/more', save); // SAFE:missing-auth
module.exports = router;
