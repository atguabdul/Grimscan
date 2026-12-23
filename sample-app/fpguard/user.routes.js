import express from 'express';
import { updateUserRole, deleteUser, purgeUser } from './user.controller.js';
import { isAuthenticatedUser, authorizeRoles } from './auth.js';
const router = express.Router();
router
  .route('/admin/user/:id')
  .put(isAuthenticatedUser, authorizeRoles('admin'), updateUserRole)
  .delete(isAuthenticatedUser, authorizeRoles('admin'), deleteUser);
router.route('/open/user/:id').delete(purgeUser);
export default router;
