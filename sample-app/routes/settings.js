const router = require('express').Router();
const { protect } = require('../middleware');
const _ = require('lodash');

router.post('/merge', protect, (req, res) => {
  const settings = _.defaultsDeep({}, req.body, { theme: 'light' }); // VULN:prototype-pollution
  res.json(settings);
});

router.post('/merge/fixed', protect, (req, res) => {
  const theme = req.body.theme === 'dark' ? 'dark' : 'light';
  const settings = { theme }; // SAFE:prototype-pollution
  res.json(settings);
});

router.patch('/path', protect, (req, res) => {
  const settings = {};
  _.set(settings, req.query.path, req.body.value); // VULN:prototype-pollution
  res.json(settings);
});

router.patch('/path/fixed', protect, (req, res) => {
  const settings = {};
  _.set(settings, 'ui.theme', req.body.value); // SAFE:prototype-pollution
  res.json(settings);
});

router.patch('/section', protect, (req, res) => {
  const settings = { ui: {} };
  settings[req.body.section][req.body.key] = req.body.value; // VULN:prototype-pollution
  res.json(settings);
});

router.patch('/section/fixed', protect, (req, res) => {
  const settings = Object.create(null);
  settings.ui = Object.create(null);
  if (req.body.section !== 'ui' || typeof req.body.key !== 'string') return res.sendStatus(400);
  settings[req.body.section][req.body.key] = req.body.value; // SAFE:prototype-pollution
  res.json(settings);
});

module.exports = router;
