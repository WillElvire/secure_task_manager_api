const express = require('express');
const { verifyToken } = require('../middleware/auth');
const AppError = require('../utils/appError');
const catchAsync = require('../utils/catchAsync');

// In-memory task store: { id, ownerId, title, completed }
const tasks = [];

const router = express.Router();

// Protect all task routes
router.use(verifyToken);

// POST /tasks -> create task
router.post(
  '/',
  catchAsync(async (req, res, next) => {
    const { title } = req.body;
    if (!title) {
      return next(new AppError('Task title is required', 400));
    }

    const task = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      ownerId: req.user.id,
      title,
      completed: false,
    };
    tasks.push(task);
    res.status(201).json({ status: 'success', data: { task } });
  }),
);

// GET /tasks -> list current user's tasks
router.get(
  '/',
  catchAsync(async (req, res, next) => {
    const userTasks = tasks.filter((t) => t.ownerId === req.user.id);
    res.json({ status: 'success', results: userTasks.length, data: { tasks: userTasks } });
  }),
);

// DELETE /tasks/:id -> delete only if owner
router.delete(
  '/:id',
  catchAsync(async (req, res, next) => {
    const { id } = req.params;
    const index = tasks.findIndex((t) => t.id === id);
    if (index === -1) {
      return next(new AppError('Task not found', 404));
    }
    if (tasks[index].ownerId !== req.user.id) {
      return next(new AppError('You are not allowed to delete this task', 403));
    }
    tasks.splice(index, 1);
    res.status(204).send();
  }),
);

module.exports = router;
