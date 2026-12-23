import { User } from './db.js';
const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

export const updateUserRole = asyncHandler(async (req, res, next) => {
  const user = await User.findByIdAndUpdate(req.params.id, req.body); // SAFE:idor
  res.status(200).json({ success: true, user });
});
export const deleteUser = asyncHandler(async (req, res, next) => {
  const user = await User.findByIdAndDelete(req.params.id); // SAFE:idor
  res.status(200).json({ success: true });
});
export const purgeUser = asyncHandler(async (req, res, next) => {
  const user = await User.findByIdAndDelete(req.params.id); // VULN:idor
  res.status(200).json({ success: true });
});
