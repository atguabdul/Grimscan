const express = require('express');
const { protect } = require('./guards');
const gated = require('./mountgate.routes');
const app = express();
app.use('/secure-ops', protect, gated);   // login gate applied at the mount
module.exports = app;
