// server.js
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
const PORT = 3000;
const SECRET_KEY = 'your-very-secure-secret'; 


app.use(cors());


app.use(express.json());


let users = [
    { 
        id: 1, 
        firstName: 'Admin',
        lastName: 'User',
        email: 'admin@example.com', 
        password: bcrypt.hashSync('admin123', 10), 
        role: 'admin', 
        verified: true
    }
];


app.post('/api/register', async (req, res) => {
    const { firstName, lastName, email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: 'Email and password required' });
    }

    
    const existing = users.find(u => u.email === email);
    if (existing) {
        return res.status(409).json({ error: 'User already exists' });
    }

    
    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = {
        id: users.length + 1,
        firstName,
        lastName,
        email,
        password: hashedPassword,
        role: 'user', 
        verified: true 
    };

    users.push(newUser);
    res.status(201).json({ message: 'User registered', user: { email: newUser.email, role: newUser.role } });
});


app.post('/api/login', async (req, res) => {
    const { email, password } = req.body;

    const user = users.find(u => u.email === email);
    if (!user || !await bcrypt.compare(password, user.password)) {
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    
    const token = jwt.sign(
        { id: user.id, email: user.email, role: user.role, firstName: user.firstName, lastName: user.lastName },
        SECRET_KEY,
        { expiresIn: '1h' }
    );

    res.json({ 
        token, 
        user: { firstName: user.firstName, lastName: user.lastName, email: user.email, role: user.role } 
    });
});




app.get('/api/profile', authenticateToken, (req, res) => {
    res.json({ user: req.user });
});


app.get('/api/admin/dashboard', authenticateToken, authorizeRole('admin'), (req, res) => {
    res.json({ message: 'Welcome to admin dashboard!', data: 'Secret admin info' });
});


function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; 

    if (!token) {
        return res.status(401).json({ error: 'Access token required' });
    }

    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid or expired token' });
        req.user = user;
        next();
    });
}


function authorizeRole(role) {
    return (req, res, next) => {
        if (req.user.role !== role) {
            return res.status(403).json({ error: 'Access denied: insufficient permissions' });
        }
        next();
    };
}


app.listen(PORT, () => {
    console.log(`Backend running on http://localhost:${PORT}`);
    console.log(`Try logging in with:\n - Admin: email=admin@example.com, password=admin123`);
});