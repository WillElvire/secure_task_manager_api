require('dotenv').config();

const express = require('express');
const helmet = require('helmet');
const xss = require('xss-clean');
const mongoSanitize = require('express-mongo-sanitize');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const morgan = require('morgan');

const AppError = require('./src/utils/appError');
const globalErrorHandler = require('./src/middleware/errorHandler');
const { router: authRouter } = require('./src/routes/authRoutes');
const taskRouter = require('./src/routes/taskRoutes');

const app = express();

// Global middlewares
app.use(helmet());
app.use(morgan('dev'));
app.use(express.json());
app.use(cookieParser());
app.use(xss());
app.use(mongoSanitize());

// Basic global rate limiter (extra safety)
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
});
app.use(globalLimiter);

// Routes
app.use('/auth', authRouter);
app.use('/tasks', taskRouter);

app.get('/', (req, res) => {
  res.json({ status: 'ok', message: 'Secure Task Manager API' });
});

// Handle unknown routes
app.all('*', (req, res, next) => {
  next(new AppError(`Cannot find ${req.originalUrl} on this server`, 404));
});

// Global error handler
app.use(globalErrorHandler);

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  console.log(`Task Manager API running on port ${PORT}`);
});
