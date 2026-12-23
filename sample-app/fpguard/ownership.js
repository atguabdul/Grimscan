const express = require('express');
const { Note, Task, Project } = require('../models');
const { protect, assertWriter, canEditDoc } = require('./guards');
const router = express.Router();

router.put('/notes/:id', protect, async (req, res) => {
  await assertWriter(req.params.id, req.user.id);
  const n = await Note.findByIdAndUpdate(req.params.id, req.body); // SAFE:idor
  res.json(n);
});
router.put('/notes-open/:id', protect, async (req, res) => {
  const n = await Note.findByIdAndUpdate(req.params.id, req.body); // VULN:idor
  res.json(n);
});

router.delete('/tasks/:id', protect, async (req, res) => {
  const uid = req.user._id;
  const task = await Task.findById(req.params.id); // SAFE:idor
  if (task.owner.toString() !== uid.toString()) return res.sendStatus(403);
  await task.deleteOne();
  res.json({ ok: true });
});
router.delete('/tasks-open/:id', protect, async (req, res) => {
  const task = await Task.findById(req.params.id); // VULN:idor
  await task.deleteOne();
  res.json({ ok: true });
});

router.get('/boards/:id', protect, async (req, res) => {
  const project = await Project.findById(req.params.id); // SAFE:idor
  if (!project.members.includes(req.user.id)) return res.sendStatus(403);
  res.json(project);
});
router.get('/boards-open/:id', protect, async (req, res) => {
  const project = await Project.findById(req.params.id); // VULN:idor
  res.json(project);
});

router.put('/projects/:id', protect, async (req, res) => {
  const project = await Project.findById(req.params.id); // SAFE:idor
  if (!canEditDoc(req.user, project)) return res.sendStatus(403);
  await Project.findByIdAndUpdate(req.params.id, req.body);
  res.json({ ok: true });
});
router.put('/projects-open/:id', protect, async (req, res) => {
  const project = await Project.findByIdAndUpdate(req.params.id, req.body); // VULN:idor
  res.json(project);
});

module.exports = router;
