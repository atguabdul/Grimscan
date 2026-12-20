const Koa = require('koa');
const Router = require('@koa/router');
const { Note, pool: db } = require('../models');
const app = new Koa();
const router = new Router();

router.get('/k/users/:id', async (ctx) => {
  const rows = await db.query(`SELECT * FROM users WHERE id = ${ctx.params.id}`); // VULN:sqli
  ctx.body = rows;
});

router.put('/k/notes/:id', async (ctx) => {
  const note = await Note.findByIdAndUpdate(ctx.params.id, ctx.request.body, { new: true }); // VULN:idor
  ctx.body = note;
});

router.get('/k/private/notes/:id', async (ctx) => {
  const note = await Note.findById(ctx.params.id); // SAFE:idor
  if (!note) ctx.throw(404);
  if (!ctx.state.user || note.owner !== ctx.state.user.id) ctx.throw(403);
  ctx.body = note;
});

router.post('/k/notes', async (ctx) => { // VULN:missing-auth
  ctx.body = await Note.create({ owner: ctx.request.body.owner, text: ctx.request.body.text });
});

router.post('/k/private/notes', async (ctx) => { // SAFE:missing-auth
  if (!ctx.state.user) ctx.throw(401);
  ctx.body = await Note.create({ owner: ctx.state.user.id, text: ctx.request.body.text });
});

app.use(router.routes());
module.exports = app;
