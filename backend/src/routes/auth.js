const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('../db');
const { guestMiddleware } = require('../middleware/auth');

const JWT_SECRET = process.env.JWT_SECRET || 'your_secret_key';

const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'strict',
  maxAge: 7 * 24 * 60 * 60 * 1000
};

router.get('/login', guestMiddleware, (req, res) => {
  res.render('login', {
    loginError: null,
    signupError: null,
    signupSuccess: null,
    old: {},
    activeForm: req.query.form === 'signup' ? 'signup' : 'login' // ✅ add this line
  });
});

router.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.render('login', {
      loginError: 'Username and password are required',
      signupError: null,
      signupSuccess: null,
      old: { username }
    });
  }

  try {
    const [rows] = await pool.query(
      'SELECT user_id, username, email, password_hash, is_active FROM users WHERE username = ?',
      [username]
    );

    if (rows.length === 0) {
      return res.render('login', {
        loginError: 'Invalid username or password',
        signupError: null,
        signupSuccess: null,
        old: { username }
      });
    }

    const user = rows[0];

    if (!user.is_active) {
      return res.render('login', {
        loginError: 'Your account has been disabled',
        signupError: null,
        signupSuccess: null,
        old: { username }
      });
    }

    const passwordMatch = await bcrypt.compare(password, user.password_hash);
    if (!passwordMatch) {
      return res.render('login', {
        loginError: 'Invalid username or password',
        signupError: null,
        signupSuccess: null,
        old: { username }
      });
    }

    const token = jwt.sign(
      { user_id: user.user_id, username: user.username, email: user.email },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.cookie('token', token, COOKIE_OPTIONS);
    return res.redirect('/home'); // ✅ changed

  } catch (err) {
    console.error(err);
    return res.render('login', {
      loginError: 'Something went wrong. Please try again.',
      signupError: null,
      signupSuccess: null,
      old: { username }
    });
  }
});

router.post('/signup', async (req, res) => {
  const { username, email, password, confirmPassword } = req.body;

  if (!username || !email || !password || !confirmPassword) {
    return res.render('login', {
      loginError: null,
      signupError: 'All fields are required',
      signupSuccess: null,
      old: { username, email },
      activeForm: 'signup'
    });
  }

  if (password !== confirmPassword) {
    return res.render('login', {
      loginError: null,
      signupError: 'Passwords do not match',
      signupSuccess: null,
      old: { username, email },
      activeForm: 'signup'
    });
  }

  if (password.length < 8) {
    return res.render('login', {
      loginError: null,
      signupError: 'Password must be at least 8 characters',
      signupSuccess: null,
      old: { username, email },
      activeForm: 'signup'
    });
  }

  try {
    const [existing] = await pool.query(
      'SELECT user_id FROM users WHERE email = ? OR username = ?',
      [email, username]
    );

    if (existing.length > 0) {
      return res.render('login', {
        loginError: null,
        signupError: 'Email or username already taken',
        signupSuccess: null,
        old: { username, email },
        activeForm: 'signup'
      });
    }

    const password_hash = await bcrypt.hash(password, 12);

    const [result] = await pool.query(
      'INSERT INTO users (username, email, password_hash, is_active) VALUES (?, ?, ?, 1)',
      [username, email, password_hash]
    );

    const token = jwt.sign(
      { user_id: result.insertId, username, email },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.cookie('token', token, COOKIE_OPTIONS);
    return res.redirect('/home'); // ✅ changed

  } catch (err) {
    console.error(err);
    return res.render('login', {
      loginError: null,
      signupError: 'Something went wrong. Please try again.',
      signupSuccess: null,
      old: { username, email },
      activeForm: 'signup'
    });
  }
});

router.post('/logout', (req, res) => {
  res.clearCookie('token');
  return res.redirect('/login');
});

module.exports = router;