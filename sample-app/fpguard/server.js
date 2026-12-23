import express from 'express';
import userRoutes from './user.routes.js';
const app = express();
app.use('/api/v2', userRoutes);
export default app;
