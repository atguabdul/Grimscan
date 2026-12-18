const app = require('express')();
const secure = require('./routes/secure');

function authenticate(req, res, next) {
  if (!req.user) return res.sendStatus(401);
  next();
}

app.use('/s', authenticate, secure);
app.use('/o', require('./routes/open'));
module.exports = app;
