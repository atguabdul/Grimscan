export const isAuthenticatedUser = (req, res, next) => { if (!req.user) return res.sendStatus(401); next(); };
export const authorizeRoles = (...roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) return res.sendStatus(403);
  next();
};
