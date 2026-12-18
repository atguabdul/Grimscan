const router = require('express').Router();
const jwt = require('jsonwebtoken');

router.patch('/profiles/:githubId', async (req, res) => { // VULN:missing-auth
  const user = await User.findOne({ githubId: req.params.githubId }); // VULN:idor
  user.bio = req.body.bio;
  await user.save();
  res.sendStatus(204);
});

router.get('/profiles/:githubId', async (req, res) => {
  const githubId = parseInt(req.params.githubId, 10);
  if (req.user?.githubId !== githubId) return res.sendStatus(403);
  res.json(await User.findOne({ githubId })); // SAFE:idor
});

router.post('/send/:apikey', (req, res) => { // SAFE:missing-auth
  if (req.params.apikey !== process.env.SEND_KEY) return res.sendStatus(403);
  res.sendStatus(202);
});

function verifySession(req, res, next) {
  const decoded = jwt.verify(req.headers.authorization, process.env.JWT_SECRET, { algorithms: ['HS256'] });
  req.body.userId = decoded.id;
  next();
}

router.post('/mine', verifySession, async (req, res) => {
  res.json(await User.findById(req.body.userId)); // SAFE:idor
});

router.post('/batch', verifySession, async (req, res) => {
  const ids = req.body.ids;
  res.json(await db.query(`SELECT * FROM t WHERE id IN (${ids.map(() => '?').join(',')})`, ids)); // SAFE:sqli
});

router.get('/documents/:name', (req, res) => {
  const name = req.params.name;
  if (!/^[a-z0-9_-]+$/.test(name)) return res.sendStatus(400);
  res.sendFile(path.join(__dirname, 'docs', name)); // SAFE:path-traversal
});

module.exports = router;
