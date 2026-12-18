const express = require('express');
const { protect, isOwner, requireRole } = require('./middleware');
const orders = require('./routes/orders');
const billing = require('./routes/billing');
const messages = require('./routes/messages');
const misc = require('./routes/misc');
const profileController = require('./routes/profileController');
const projects = require('./routes/projects');
const cards = require('./routes/cards');
const posts = require('./routes/posts');
const tools = require('./routes/tools');
const accounts = require('./routes/accounts');
const settings = require('./routes/settings');
const session = require('./routes/session');
const publicRoutes = require('./routes/public');
const admin2 = require('./routes/admin2');

const app = express();
app.use(express.json());
app.use('/api/orders', orders);
app.use('/api/billing', billing);
app.use('/api/messages', messages);
app.use('/api', misc);
app.use('/api/projects', projects);
app.use('/api/wallet', cards);
app.use('/api/tools', tools);
app.use('/api/accounts', accounts);
app.use('/api/settings', settings);
app.use('/api/session', session);
app.use('/api/public', publicRoutes);
app.use('/api/admin2', admin2);

// Controller-style routes: the handler lives in another file.
app.get('/api/profiles/:userId', protect, profileController.getProfile);
app.put('/api/profiles/:userId', protect, isOwner, profileController.updateProfile);

app.get('/api/drafts/:id', protect, posts.getDraft);
app.get('/api/drafts/mine/:id', protect, posts.getMyDraft);
app.delete('/api/posts/:id', protect, posts.deletePost);
app.put('/api/posts/:id', protect, posts.editPost);

app.listen(3000);
