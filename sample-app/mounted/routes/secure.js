const router = require('express').Router();

router.post('/notes', (req, res) => res.sendStatus(201)); // SAFE:missing-auth
router.delete('/notes/:id', (req, res) => res.sendStatus(204)); // SAFE:missing-auth
module.exports = router;
