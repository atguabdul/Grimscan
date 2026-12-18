const router = require('express').Router();

router.post('/notes', (req, res) => res.sendStatus(201)); // VULN:missing-auth
router.delete('/notes/:id', (req, res) => res.sendStatus(204)); // VULN:missing-auth
router.post('/forgotpassword', (req, res) => res.sendStatus(202)); // SAFE:missing-auth
module.exports = router;
