// Controller-style handlers. The routes (and their middleware) are in app.js.
const { User } = require('../models');

// 11. protect only, no ownership check: any user can read any profile.
exports.getProfile = async (req, res) => {
  const user = await User.findById(req.params.userId); // VULN
  res.json(user);
};

// S11. Safe: the route in app.js runs isOwner first.
exports.updateProfile = async (req, res) => {
  const user = await User.findByIdAndUpdate(req.params.userId, { email: req.body.email }); // SAFE
  res.json(user);
};
