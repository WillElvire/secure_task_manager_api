const jwt = require('jsonwebtoken');
const AppError = require('../utils/appError');

const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-key';

exports.signToken = (user) => {
  return jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, {
    expiresIn: '1h',
  });
};

exports.verifyToken = (req, res, next) => {
  try {
    const token = req.cookies?.token;
    if (!token) {
      return next(new AppError('Authentication required', 401));
    }
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    return next();
  } catch (err) {
    return next(new AppError('Invalid or expired token', 401));
  }
};
