const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const low = require('lowdb');
const FileSync = require('lowdb/adapters/FileSync');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

app.use(cors());
app.use(express.json());

// ── Database (DBMS concept) ──────────────────────────────────────────────────
const adapter = new FileSync(path.join(__dirname, 'db.json'));
const db = low(adapter);
db.defaults({ users: [], messages: [], rooms: [{ id: 'general', name: 'General' }, { id: 'random', name: 'Random' }, { id: 'projects', name: 'Projects' }] }).write();

const JWT_SECRET = 'chat_app_secret_key_2024';

// ── Inverted Index (DSA concept) ─────────────────────────────────────────────
// Maps word -> [{ messageId, roomId }]
const invertedIndex = {};

function tokenize(text) {
  return text.toLowerCase().replace(/[^a-z0-9\s]/g, '').split(/\s+/).filter(Boolean);
}

function indexMessage(msg) {
  const words = tokenize(msg.text);
  words.forEach(word => {
    if (!invertedIndex[word]) invertedIndex[word] = [];
    invertedIndex[word].push({ messageId: msg.id, roomId: msg.roomId });
  });
}

function searchMessages(query, roomId) {
  const words = tokenize(query);
  if (!words.length) return [];

  // For each word, get matching message IDs
  const sets = words.map(word => {
    const entries = invertedIndex[word] || [];
    return new Set(entries.filter(e => !roomId || e.roomId === roomId).map(e => e.messageId));
  });

  // Intersection of all sets (AND logic) — DSA: set intersection
  const intersection = sets.reduce((a, b) => new Set([...a].filter(x => b.has(x))));

  const messages = db.get('messages').filter(m => intersection.has(m.id)).value();
  return messages.sort((a, b) => b.timestamp - a.timestamp);
}

// Build index on startup
db.get('messages').value().forEach(indexMessage);

// ── Auth Middleware ───────────────────────────────────────────────────────────
function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// ── REST API ──────────────────────────────────────────────────────────────────
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
  if (db.get('users').find({ username }).value()) return res.status(409).json({ error: 'Username taken' });

  const hashed = await bcrypt.hash(password, 10);
  const user = { id: uuidv4(), username, password: hashed, createdAt: Date.now() };
  db.get('users').push(user).write();

  const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, username, id: user.id });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = db.get('users').find({ username }).value();
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });

  const valid = await bcrypt.compare(password, user.password);
  if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

  const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, username, id: user.id });
});

app.get('/api/rooms', authMiddleware, (req, res) => {
  res.json(db.get('rooms').value());
});

app.get('/api/messages/:roomId', authMiddleware, (req, res) => {
  const messages = db.get('messages').filter({ roomId: req.params.roomId }).value();
  res.json(messages.sort((a, b) => a.timestamp - b.timestamp).slice(-100));
});

app.get('/api/search', authMiddleware, (req, res) => {
  const { q, roomId } = req.query;
  if (!q) return res.json([]);
  const results = searchMessages(q, roomId || null);
  res.json(results);
});

// ── Socket.IO (Networking + OS concurrency concepts) ─────────────────────────
const onlineUsers = new Map(); // userId -> { username, socketId, rooms: Set }

io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  if (!token) return next(new Error('No token'));
  try {
    socket.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    next(new Error('Invalid token'));
  }
});

io.on('connection', (socket) => {
  const { id: userId, username } = socket.user;
  onlineUsers.set(userId, { username, socketId: socket.id, rooms: new Set() });
  io.emit('online_users', [...onlineUsers.values()].map(u => u.username));

  socket.on('join_room', (roomId) => {
    socket.join(roomId);
    onlineUsers.get(userId)?.rooms.add(roomId);
    socket.to(roomId).emit('user_joined', { username, roomId });
  });

  socket.on('send_message', ({ roomId, text }) => {
    if (!text?.trim()) return;
    const msg = {
      id: uuidv4(),
      roomId,
      userId,
      username,
      text: text.trim(),
      timestamp: Date.now(),
    };
    db.get('messages').push(msg).write();
    indexMessage(msg);  // Update inverted index (DSA)
    io.to(roomId).emit('new_message', msg);
  });

  socket.on('typing', ({ roomId, isTyping }) => {
    socket.to(roomId).emit('typing', { username, isTyping });
  });

  socket.on('disconnect', () => {
    onlineUsers.delete(userId);
    io.emit('online_users', [...onlineUsers.values()].map(u => u.username));
  });
});

const PORT = process.env.PORT || 3001;
server.listen(PORT, () => console.log(`Server running on port ${PORT}`));
