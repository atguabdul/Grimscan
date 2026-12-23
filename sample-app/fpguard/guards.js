// Named ownership / permission / auth helpers used by the secure fixtures.
module.exports = {
  protect: (req, res, next) => { if (!req.user) return res.sendStatus(401); next(); },
  assertWriter: async (resourceId, userId) => { /* throws if not owner */ },
  findOwnedAgent: async (agentId, userId) => ({ id: agentId }),
  canEditDoc: (user, doc) => user && doc && doc.owner === user.id,
  assertCanCancel: (req, booking) => ({ ok: booking.owner === req.user.id, status: 403 }),
  requireUser: async (req, res) => { if (!req.user) { res.sendStatus(401); return false; } return true; },
  scopedRead: async (pool, req, fn) => fn({ userId: req.user.id }),
  requireScope: (req) => ({ userId: req.user.id }),
  branchFilter: (user) => ({ branch: user.branch }),
};
