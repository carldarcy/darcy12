const authorizeRoles = (...allowedRoles) => {
  return (req, res, next) => {
    // Safety check (middleware order mistake)
    if (!req.user || !req.user.role) {
      return res.status(401).json({ message: 'Unauthorized' });
    }

    // Role check
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ message: 'Forbidden: Access denied' });
    }

    // Role allowed
    next();
  };
};

module.exports = authorizeRoles;
