const Fastify = require('fastify');
const fp = async (fastify) => {
  fastify.post('/devices/:id', { preHandler: [fastify.rateLimit, fastify.requireAuth] }, async (req, reply) => { // SAFE:missing-auth
    const order = await fastify.db.updateDevice(req.params.id, req.body);
    reply.send(order);
  });
  fastify.post('/devices-open/:id', async (req, reply) => { // VULN:missing-auth
    const order = await fastify.db.updateDevice(req.params.id, req.body);
    reply.send(order);
  });
};
module.exports = fp;
