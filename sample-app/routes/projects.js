// Projects and their tasks: nested routers, file-wide middleware, validation
// that is NOT authorization, and a whole query object from the client.
const express = require('express');
const mongoose = require('mongoose');
const { protect, isOwner } = require('../middleware');
const { Project, Task, Order } = require('../models');

const router = express.Router();
router.use(protect); // every route below needs a login (authentication only)

// 12. Validating the id format is not the same as checking who owns it.
router.get('/:id', async (req, res) => {
  const { id } = req.params;
  if (!mongoose.isValidObjectId(id)) return res.status(400).end();
  const project = await Project.findById(id); // VULN
  res.json(project);
});

// 13. Nested router: both ids come from the URL, neither is checked.
const tasks = express.Router({ mergeParams: true });
tasks.get('/:taskId', async (req, res) => {
  const task = await Task.findOne({ _id: req.params.taskId, project: req.params.projectId }); // VULN
  res.json(task);
});
router.use('/:projectId/tasks', tasks);

// 14. The whole query string becomes the filter: ?owner=<anyone>
router.get('/', async (req, res) => {
  res.json(await Project.find(req.query)); // VULN
});

// 15. Mongoose updateOne by id, owner never checked.
router.patch('/:id/archive', async (req, res) => {
  await Project.updateOne({ _id: req.params.id }, { archived: true }); // VULN
  res.status(204).end();
});

// S12. Safe: owner check chained onto the query.
router.get('/:id/summary', async (req, res) => {
  const p = await Project.findOne({ _id: req.params.id }).where('owner').equals(req.user.id); // SAFE
  res.json(p);
});

// S13. Safe: delete scoped to the user in the same filter.
router.delete('/:id', async (req, res) => {
  await Project.deleteOne({ _id: req.params.id, owner: req.user._id }); // SAFE
  res.status(204).end();
});

// S14. Safe: count of MY tasks; the client only picks a status word.
router.get('/stats/count', async (req, res) => {
  res.json({ n: await Task.countDocuments({ owner: req.user.id, status: req.query.status }) }); // SAFE
});

module.exports = router;
