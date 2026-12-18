const jwt = require('jsonwebtoken');

// Authentication: WHO are you? Sets req.user. It does NOT check ownership.
exports.protect = (req, res, next) => {
  try {
    req.user = jwt.verify(req.headers.authorization.split(' ')[1], process.env.JWT_SECRET);
    next();
  } catch (e) {
    res.status(401).end();
  }
};

// Authorization: is this YOUR record? (only checks the :userId in the URL)
exports.isOwner = (req, res, next) => {
  if (String(req.params.userId) !== String(req.user.id)) return res.status(403).end();
  next();
};

exports.requireRole = (role) => (req, res, next) => {
  if (req.user.role !== role) return res.status(403).end();
  next();
};
