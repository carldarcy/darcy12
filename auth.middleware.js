const jwt = require('jsonwebtoken');

const authenticate = (req, res, next) => {
  const authHeader = req.headers['authorization'];

  // 1. Missing token
  if (!authHeader) {
    return res.status(401).json({ message: 'Access denied. No token provided.' });
  }

  // 2. Extract token
  const token = authHeader.split(' ')[1];
  if (!token) {
    return res.status(401).json({ message: 'Access denied. Invalid token format.' });
  }

  try {
    // 3. Verify token
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // 4. Attach user to request
    req.user = {
      userId: decoded.userId,
      role: decoded.role,
      department: decoded.department
    };

    next();
  } catch (err) {
    // 5. Invalid or expired token
    return res.status(403).json({ message: 'Invalid or expired token.' });
  }
};

module.exports = authenticate;
const authenticate = require('./auth.middleware');

app.get('/api/dashboard', authenticate, (req, res) => {
  res.json({
    message: 'Welcome',
    user: req.user
  });
});
