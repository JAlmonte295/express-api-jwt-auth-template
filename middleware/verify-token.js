const jwt = require('jsonwebtoken');

// This function is Express middleware. It is designed to be used as a
// "gatekeeper" for routes that require a user to be authenticated.
function verifyToken(req, res, next) {
  try {
    // 1. GET THE TOKEN FROM THE REQUEST
    // =================================
    // The token is expected to be in the 'Authorization' header,
    // formatted as "Bearer <token>".
    const authHeader = req.headers.authorization;

    // Check if the header exists and is in the correct format.
    // This is a "guard clause" that prevents errors if the header is missing.
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ err: 'Authorization header is missing or invalid.' });
    }

    // Extract the token string by splitting the header and taking the second part.
    const token = authHeader.split(' ')[1];

    // 2. VERIFY THE TOKEN
    // ===================
    // jwt.verify() does three things:
    //   a. Checks that the signature is valid using the secret key. This proves
    //      the token hasn't been tampered with.
    //   b. Checks if the token has expired (if an expiration was set).
    //   c. If both checks pass, it returns the decoded payload.
    // If verification fails, it throws an error, which is caught by the `catch` block.
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // 3. ATTACH USER INFO TO THE REQUEST
    // ==================================
    // If the token is valid, we attach the decoded payload to the request object.
    // This makes the user's information (like their _id) available to any
    // subsequent middleware or the final route handler.
    req.user = decoded.payload;

    // 4. PASS CONTROL TO THE NEXT MIDDLEWARE
    // ======================================
    // `next()` tells Express to move on to the next function in the chain,
    // which will be our actual protected route handler (e.g., getting user details).
    next();
  } catch (err) {
    // If jwt.verify() throws an error, it means the token is invalid.
    // We send back a 401 Unauthorized status and an error message.
    res.status(401).json({ err: 'Invalid token.' });
  }
}

module.exports = verifyToken;