const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET || 'your_secret_key';

function authMiddleware(req, res, next) {
  const token = req.cookies.token;
  if (!token) return res.redirect('/login');
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    res.locals.user = decoded;
    next();
  } catch (err) {
    res.clearCookie('token');
    return res.redirect('/login');
  }
}

function guestMiddleware(req, res, next) {
  const token = req.cookies?.token;
  if (!token) return next();
  try {
    jwt.verify(token, JWT_SECRET);
    return res.redirect('/home');
  } catch {
    next();
  }
}

// ✅ new — allows anyone but sets user if logged in
function optionalAuth(req, res, next) {
  const token = req.cookies?.token;
  if (!token) return next();
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    res.locals.user = decoded;
  } catch {
    res.clearCookie('token');
  }
  next();
}

module.exports = { authMiddleware, guestMiddleware, optionalAuth };