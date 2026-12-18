const router = require('express').Router();
const { protect } = require('../middleware');
const notes = new Map();

router.post('/notes', (req, res) => { // VULN:missing-auth
  notes.set(req.body.id, req.body.text);
  res.sendStatus(201);
});

router.put('/notes/:id', (req, res) => { // VULN:missing-auth
  notes.set(req.params.id, req.body.text);
  res.sendStatus(204);
});

router.delete('/notes/:id', (req, res) => { // VULN:missing-auth
  notes.delete(req.params.id);
  res.sendStatus(204);
});

router.post('/login', (req, res) => { // SAFE:missing-auth
  res.sendStatus(401);
});

router.post('/notes/clear', protect, (req, res) => { // SAFE:missing-auth
  notes.clear();
  res.sendStatus(204);
});

router.post('/webhook', (req, res) => { // SAFE:missing-auth
  res.sendStatus(202);
});

module.exports = router;
