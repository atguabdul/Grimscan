const express = require('express');
const router = express.Router();
const { exec } = require('child_process');
const fs = require('fs');
const axios = require('axios');
const ejs = require('ejs');
const yaml = require('js-yaml');
const { User, pool: db } = require('../models');

router.get('/x/ping', (req, res) => {
  exec(`ping -c1 ${req.query.host}`, (e, out) => res.send(out)); // VULN:cmdi
});

router.post('/x/calc', (req, res) => {
  res.json(eval(req.body.expr)); // VULN:code-injection
});

router.get('/x/fetch', (req, res) => {
  axios.get(req.query.url).then(r => res.send(r.data)); // VULN:ssrf
});

router.get('/x/go', (req, res) => {
  res.redirect(req.query.next); // VULN:open-redirect
});

router.get('/x/file/:name', (req, res) => {
  fs.readFile('./uploads/' + req.params.name, (e, d) => res.send(d)); // VULN:path-traversal
});

router.post('/x/tpl', (req, res) => {
  res.send(ejs.render(req.body.tpl)); // VULN:ssti
});

router.post('/x/yaml', (req, res) => {
  res.json(yaml.load(req.body.y)); // VULN:deserialization
});

router.post('/x/find', (req, res) => {
  User.findOne({ email: req.body.email, token: req.body.token }).then(u => res.json(u)); // VULN:nosqli
});

router.get('/x/echo', (req, res) => {
  res.send('<div>' + req.query.msg + '</div>'); // VULN:xss
});

router.get('/x/sql', (req, res) => {
  db.query("SELECT * FROM t WHERE n = '" + req.query.n + "'"); // VULN:sqli
});

module.exports = router;
