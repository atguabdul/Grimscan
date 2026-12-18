const router = require('express').Router();
const jwt = require('jsonwebtoken');
const { protect } = require('../middleware');
const secret = process.env.JWT_SECRET;

router.post('/identity', (req, res) => {
  req.user = jwt.decode(req.body.token); // VULN:jwt
  res.json({ id: req.user.sub });
});

router.post('/identity/fixed', (req, res) => {
  req.user = jwt.verify(req.body.token, secret, { algorithms: ['HS256'] }); // SAFE:jwt
  res.json({ id: req.user.sub });
});

router.post('/verify', (req, res) => {
  const claims = jwt.verify(req.body.token, secret); // VULN:jwt
  res.json({ id: claims.sub });
});

router.post('/verify/fixed', (req, res) => {
  const claims = jwt.verify(req.body.token, secret, { algorithms: ['HS256'] }); // SAFE:jwt
  res.json({ id: claims.sub });
});

router.post('/issue', protect, (req, res) => {
  const token = jwt.sign({ sub: req.user.id }, null, { algorithm: 'none' }); // VULN:jwt
  res.json({ token });
});

router.post('/issue/fixed', protect, (req, res) => {
  const token = jwt.sign({ sub: req.user.id }, secret, { algorithm: 'HS256' }); // SAFE:jwt
  res.json({ token });
});

router.post('/renew', protect, (req, res) => {
  const token = jwt.sign({ sub: req.user.id }, 'secret'); // VULN:jwt
  res.json({ token });
});

router.post('/renew/fixed', protect, (req, res) => {
  const token = jwt.sign({ sub: req.user.id }, secret, { expiresIn: '15m' }); // SAFE:jwt
  res.json({ token });
});

module.exports = router;
