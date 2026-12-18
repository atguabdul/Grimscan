// Non-IDOR bug classes. Each VULN has a SAFE twin right under it.
// Marker format: VULN:class or SAFE:class after //  (no class means idor)
const router = require('express').Router();
const path = require('path');
const fs = require('fs');
const { exec, execFile } = require('child_process');
const axios = require('axios');
const db = require('../models').sql;
const { User } = require('../models');

// --- SQL injection ---
router.get('/search', async (req, res) => {
  const rows = await db.query("SELECT * FROM items WHERE name = '" + req.query.q + "'"); // VULN:sqli
  res.json(rows);
});
router.get('/search-safe', async (req, res) => {
  const rows = await db.query('SELECT * FROM items WHERE name = ?', [req.query.q]); // SAFE:sqli
  res.json(rows);
});

// --- NoSQL injection: {"password": {"$ne": null}} logs in as anyone ---
router.post('/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email, password: req.body.password }); // VULN:nosqli
  res.json({ ok: !!user });
});
router.post('/login-safe', async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email), password: String(req.body.password) }); // SAFE:nosqli
  res.json({ ok: !!user });
});

// --- Command injection ---
router.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, out) => res.send(out)); // VULN:cmdi
});
router.get('/ping-safe', (req, res) => {
  execFile('ping', ['-c', '1', req.query.host], (err, out) => res.send(out)); // SAFE:cmdi
});

// --- Code injection ---
router.post('/calc', (req, res) => {
  res.json({ result: eval(req.body.expr) }); // VULN:code-injection
});
router.post('/calc-safe', (req, res) => {
  res.json({ result: Number(req.body.a) + Number(req.body.b) }); // SAFE:code-injection
});

// --- Path traversal ---
router.get('/files', (req, res) => {
  res.send(fs.readFileSync('./uploads/' + req.query.name, 'utf8')); // VULN:path-traversal
});
router.get('/files-safe', (req, res) => {
  res.sendFile(path.basename(req.query.name), { root: './uploads' }); // SAFE:path-traversal
});

// --- SSRF ---
router.get('/preview', async (req, res) => {
  const r = await axios.get(req.query.url); // VULN:ssrf
  res.send(r.data);
});
router.get('/preview-safe', async (req, res) => {
  const r = await axios.get('https://api.example.com/items/' + Number(req.query.id)); // SAFE:ssrf
  res.send(r.data);
});

// --- Open redirect ---
router.get('/go', (req, res) => {
  res.redirect(req.query.next); // VULN:open-redirect
});
router.get('/go-safe', (req, res) => {
  res.redirect('/dashboard/' + req.query.tab); // SAFE:open-redirect
});

module.exports = router;
