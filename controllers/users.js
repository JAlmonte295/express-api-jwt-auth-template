const express = require('express');
const router = express.Router();
const User = require('../models/user');
const verifyToken = require('../middleware/verify-token');

// =========================================================================
// All routes in this file are PROTECTED. They require a valid JWT.
// The `verifyToken` middleware is the gatekeeper that performs the AUTHENTICATION check.
// =========================================================================
// GET /users - Get all users (Protected Route)
router.get('/', verifyToken, async (req, res) => {
  try {
    // Find all users and exclude their hashed passwords from the result for security.
    const users = await User.find({}).select('-hashedPassword');
    res.json(users);
  } catch (err) {
    console.error(err);
    res.status(500).json({ err: 'Server Error' });
  }
});

// Note: This route for a single user is kept as is.
// The new route above handles the "get all users" case.
router.get('/:userId', verifyToken, async (req, res) => {
  try {
    // AUTHENTICATION vs AUTHORIZATION
    // =================================
    // AUTHENTICATION ("Who are you?") was handled by the `verifyToken` middleware.
    // It verified the JWT and attached the user's info to `req.user`.
    //
    // AUTHORIZATION ("Are you allowed to do this?") is handled here.
    // We check if the authenticated user (from the token) is the same as the
    // user whose details are being requested (from the URL parameter).
    //
    // This is a business logic rule: a user can only view their own details.
    if (req.user._id !== req.params.userId){
      // If they don't match, we send a 403 Forbidden status. The user is
      // authenticated, but not authorized for this specific action.
      return res.status(403).json({ err: "Unauthorized"});
    }

    const user = await User.findById(req.params.userId);

    if (!user) {
      return res.status(404).json({ err: 'User not found.' });
    }

    res.json({ user });
  } catch (err) {
    res.status(500).json({ err: err.message });
  }
});

module.exports = router;