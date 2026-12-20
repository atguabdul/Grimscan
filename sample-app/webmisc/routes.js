const express = require('express');
const router = express.Router();
const serialize = require('node-serialize');
const Handlebars = require('handlebars');
const cors = require('cors');

const apiKey = "sk_live_9f8c2a1b4d6e8f0a1234"; // VULN:secrets

router.use(cors({ origin: true, credentials: true })); // VULN:cors

router.get('/w/echo', (req, res) => {
  res.send(`<h1>Hello ${req.query.name}</h1>`); // VULN:xss
});

router.post('/w/render', (req, res) => {
  const tpl = Handlebars.compile(req.body.template); // VULN:ssti
  res.send(tpl({}));
});

router.post('/w/load', (req, res) => {
  const obj = serialize.unserialize(req.body.data); // VULN:deserialization
  res.json(obj);
});

module.exports = router;
