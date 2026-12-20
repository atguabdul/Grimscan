const Fastify = require('fastify');
const fastify = Fastify();
const { Note, pool: db } = require('../models');

fastify.register(require('@fastify/jwt'), { secret: process.env.JWT_SECRET });

fastify.get('/f/users/:id', async (request, reply) => {
  const rows = await db.query(`SELECT * FROM users WHERE id = ${request.params.id}`); // VULN:sqli
  return rows;
});

fastify.put('/f/notes/:id', async (request, reply) => {
  const note = await Note.findByIdAndUpdate(request.params.id, request.body, { new: true }); // VULN:idor
  return note;
});

fastify.get('/f/private/notes/:id', async (request, reply) => {
  await request.jwtVerify();
  const note = await Note.findById(request.params.id); // SAFE:idor
  if (!note) return reply.code(404).send();
  if (!request.user.id || note.owner !== request.user.id) return reply.code(403).send();
  return note;
});

fastify.post('/f/notes', async (request, reply) => { // VULN:missing-auth
  return Note.create({ owner: request.body.owner, text: request.body.text });
});

fastify.post('/f/private/notes', async (request, reply) => { // SAFE:missing-auth
  await request.jwtVerify();
  if (!request.user.id) return reply.code(403).send();
  return Note.create({ owner: request.user.id, text: request.body.text });
});

module.exports = fastify;
