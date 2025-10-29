// /controllers/auth.js
const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const User = require('../models/user'); // This path is correct, let's ensure the file system matches.
const saltRounds = 12;

// POST /auth/sign-up
// This is the REGISTRATION route. A user provides a username and password,
// which are then saved to the database.
router.post('/sign-up', async (req, res) => {
  try {
    // 1. Check if the user already exists to prevent duplicates.
    const userInDatabase = await User.findOne({ username: req.body.username });
    
    if (userInDatabase) {
      return res.status(409).json({err: 'Username already taken.'});
    }
    
    // 2. If the user doesn't exist, hash the password for security.
    // We never store plain-text passwords.
    const user = await User.create({
      username: req.body.username,
      hashedPassword: bcrypt.hashSync(req.body.password, saltRounds)
    });

    // 3. Create a JWT to automatically sign the user in.
    // The payload contains non-sensitive user information.
    // The user's ID is essential for identifying them in protected routes.
    const payload = { username: user.username, _id: user._id };

    // 4. Sign the token with the secret key. This signature ensures the token
    // hasn't been tampered with.
    const token = jwt.sign({ payload }, process.env.JWT_SECRET);

    // 5. Send the token to the client. The client will store this and send it
    // back in the Authorization header for future requests.
    res.status(201).json({ token });
  } catch (err) {
    res.status(400).json({ err: err.message });
  }
});

// POST /auth/sign-in
// This is the AUTHENTICATION route. A user provides their credentials,
// and if they are valid, the server provides a token.
router.post('/sign-in', async (req, res) => {
  try {
    // 1. Find the user in the database by their username.
    const user = await User.findOne({ username: req.body.username });

    // 2. If the user is not found, it's an authentication failure.
    // We send a generic "Invalid credentials" message for security.
    if (!user) {
      return res.status(401).json({ err: 'Invalid credentials.' });
    }

    // 3. If the user is found, compare the provided password with the stored
    // hashed password using bcrypt.
    const isPasswordCorrect = bcrypt.compareSync(
      req.body.password, user.hashedPassword
    );

    // 4. If the passwords don't match, it's an authentication failure.
    if (!isPasswordCorrect) {
      return res.status(401).json({ err: 'Invalid credentials.' });
    }

    // 5. If the password is correct, the user is AUTHENTICATED.
    // Now, we create a new JWT for them.
    const payload = { username: user.username, _id: user._id };
    const token = jwt.sign({ payload }, process.env.JWT_SECRET);

    // 6. Send the new token to the client.
    res.status(200).json({ token });
  } catch (err) {
    res.status(500).json({ err: err.message });
  }
});

module.exports = router;
