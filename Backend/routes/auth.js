const express = require('express');
const router = express.Router();
const { loginUser, registerUser, getCurrentUser } = require('../controllers/authController');
const authenticateToken = require('../middleware/auth');

// Login
router.post('/login', loginUser);

// Register
router.post('/register', registerUser);

// Get current user
router.get('/me', authenticateToken, getCurrentUser);

module.exports = router;