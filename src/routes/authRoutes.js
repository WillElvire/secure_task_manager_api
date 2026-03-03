const express = require('express');
const bcrypt = require('bcryptjs');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');

const AppError = require('../utils/appError');
const catchAsync = require('../utils/catchAsync');
const { signToken } = require('../middleware/auth');

// In-memory user store for checkpoint purposes
// In real apps, replace with a database
const users = [];

// Passport Google OAuth configuration (use env vars)
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || 'your-google-client-id';
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || 'your-google-client-secret';

passport.use(
  new GoogleStrategy(
    {
      clientID: GOOGLE_CLIENT_ID,
      clientSecret: GOOGLE_CLIENT_SECRET,
      callbackURL: '/auth/google/callback',
    },
    (accessToken, refreshToken, profile, done) => {
      // Find or create user
      let user = users.find((u) => u.googleId === profile.id);
      if (!user) {
        user = {
          id: `g-${profile.id}`,
          email: profile.emails?.[0]?.value || `user-${profile.id}@google.local`,
          googleId: profile.id,
          provider: 'google',
        };
        users.push(user);
      }
      return done(null, user);
    },
  ),
);

passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser((id, done) => {
  const user = users.find((u) => u.id === id);
  done(null, user || false);
});

const router = express.Router();

// Basic rate limiter for auth routes
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: 'Too many requests from this IP, please try again later.',
});

router.use(cookieParser());
router.use(authLimiter);
router.use(passport.initialize());

// Signup with email/password
router.post(
  '/signup',
  catchAsync(async (req, res, next) => {
    const { email, password } = req.body;
    if (!email || !password) {
      return next(new AppError('Email and password are required', 400));
    }

    const existing = users.find((u) => u.email === email);
    if (existing) {
      return next(new AppError('User already exists', 400));
    }

    const salt = await bcrypt.genSalt(10);
    const hash = await bcrypt.hash(password, salt);

    const user = { id: `local-${Date.now()}`, email, passwordHash: hash, provider: 'local' };
    users.push(user);

    const token = signToken(user);
    res
      .cookie('token', token, {
        httpOnly: true,
        secure: false, // set true with HTTPS
        sameSite: 'lax',
        maxAge: 60 * 60 * 1000,
      })
      .status(201)
      .json({ status: 'success', user: { id: user.id, email: user.email } });
  }),
);

// Login with email/password
router.post(
  '/login',
  catchAsync(async (req, res, next) => {
    const { email, password } = req.body;
    if (!email || !password) {
      return next(new AppError('Email and password are required', 400));
    }

    const user = users.find((u) => u.email === email && u.provider === 'local');
    if (!user) {
      return next(new AppError('Invalid credentials', 401));
    }

    const valid = await bcrypt.compare(password, user.passwordHash);
    if (!valid) {
      return next(new AppError('Invalid credentials', 401));
    }

    const token = signToken(user);
    res
      .cookie('token', token, {
        httpOnly: true,
        secure: false,
        sameSite: 'lax',
        maxAge: 60 * 60 * 1000,
      })
      .json({ status: 'success', user: { id: user.id, email: user.email } });
  }),
);

// Google OAuth login
router.get(
  '/google',
  passport.authenticate('google', { scope: ['profile', 'email'] }),
);

router.get(
  '/google/callback',
  passport.authenticate('google', { session: false, failureRedirect: '/auth/google/failure' }),
  (req, res) => {
    const token = signToken(req.user);
    res
      .cookie('token', token, {
        httpOnly: true,
        secure: false,
        sameSite: 'lax',
        maxAge: 60 * 60 * 1000,
      })
      .redirect('/');
  },
);

router.get('/google/failure', (req, res) => {
  res.status(401).json({ status: 'fail', message: 'Google authentication failed' });
});

// Logout clears cookie
router.post('/logout', (req, res) => {
  res.clearCookie('token').json({ status: 'success', message: 'Logged out' });
});

module.exports = { router, users };
