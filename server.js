// server.js
const express = require('express');
const multer = require('multer');
const session = require('express-session');
const bodyParser = require('body-parser');
const bcrypt = require('bcryptjs');
const fs = require('fs-extra');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 10000;

const BASE = __dirname;
const UPLOADS = path.join(BASE, 'uploads');
const PENDING = path.join(UPLOADS, 'pending');
const APPROVED = path.join(UPLOADS, 'approved');
const DATA_DIR = path.join(BASE, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');

fs.ensureDirSync(PENDING);
fs.ensureDirSync(APPROVED);
fs.ensureDirSync(DATA_DIR);

// initialize users file if missing
if (!fs.existsSync(USERS_FILE)) fs.writeJsonSync(USERS_FILE, {});

app.use(express.static(path.join(BASE, 'public')));
app.use(bodyParser.urlencoded({ extended: false }));
app.use(bodyParser.json());
app.use(session({
  secret: process.env.SESSION_SECRET || 'change_this_secret',
  resave: false,
  saveUninitialized: false
}));

function readUsers(){ return fs.readJsonSync(USERS_FILE); }
function writeUsers(u){ fs.writeJsonSync(USERS_FILE, u, { spaces: 2 }); }

function requireLogin(req, res, next){
  if (req.session && req.session.user) return next();
  return res.status(401).json({ error: 'not_logged_in' });
}

// Signup
app.post('/signup', (req, res) => {
  const { username, password, password2 } = req.body;
  if (!username || !password || password !== password2) {
    return res.status(400).send('Invalid input or passwords do not match.');
  }
  const users = readUsers();
  if (users[username]) return res.status(400).send('Username exists.');
  const hashed = bcrypt.hashSync(password, 10);
  users[username] = { password: hashed, pin: null, pending: [], files: [] };
  writeUsers(users);
  res.redirect(`/pin.html?u=${encodeURIComponent(username)}`);
});

// Set PIN
app.post('/setpin', (req, res) => {
  const { username, pin } = req.body;
  if (!username || !pin || !/^\d{4}$/.test(pin)) {
    return res.status(400).send('Invalid username or pin must be 4 digits.');
  }
  const users = readUsers();
  if (!users[username]) return res.status(400).send('User not found.');
  users[username].pin = pin;
  writeUsers(users);
  req.session.user = username;
  res.redirect('/dashboard.html');
});

// Login
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const users = readUsers();
  if (!users[username]) return res.status(400).send('Invalid username or password.');
  if (!bcrypt.compareSync(password, users[username].password)) return res.status(400).send('Invalid username or password.');
  req.session.user = username;
  res.redirect('/dashboard.html');
});

app.get('/logout', (req, res) => {
  req.session.destroy(()=>res.redirect('/'));
});

// Upload (from anonymous sender). Stored in uploads/pending and metadata added to receiver's pending list.
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 50 * 1024 * 1024 } }); // 50MB limit

app.post('/upload', upload.single('file'), async (req, res) => {
  try {
    const { receiver, pin, sender = 'Anonymous' } = req.body;
    if (!receiver || !pin || !req.file) {
      return res.status(400).send('Provide receiver, 4-digit pin and a file.');
    }
    const users = readUsers();
    const user = users[receiver];
    if (!user) return res.status(400).send('Receiver not found.');
    if (user.pin !== pin) return res.status(400).send('Incorrect PIN.');

    // save file into pending folder with a unique storedName
    const storedName = `${Date.now()}_${uuidv4()}_${req.file.originalname}`;
    const pendingPath = path.join(PENDING, storedName);
    await fs.writeFile(pendingPath, req.file.buffer);

    // add metadata to user's pending list
    const meta = {
      id: uuidv4(),
      filename: req.file.originalname,
      storedName,
      sender,
      time: new Date().toISOString()
    };
    users[receiver].pending = users[receiver].pending || [];
    users[receiver].pending.push(meta);
    writeUsers(users);

    return res.send('File uploaded and awaiting receiver approval.');
  } catch (err) {
    console.error(err);
    return res.status(500).send('Upload failed.');
  }
});

// API: get pending list for logged-in user
app.get('/api/pending', requireLogin, (req, res) => {
  const users = readUsers();
  const u = users[req.session.user];
  res.json(u.pending || []);
});

// API: get approved files for logged-in user
app.get('/api/files', requireLogin, (req, res) => {
  const users = readUsers();
  const u = users[req.session.user];
  res.json(u.files || []);
});

// Accept a pending file (move from pending to approved)
app.post('/api/accept', requireLogin, (req, res) => {
  const { id } = req.body;
  if (!id) return res.status(400).json({ error: 'missing_id' });
  const users = readUsers();
  const username = req.session.user;
  const u = users[username];
  const idx = (u.pending || []).findIndex(p => p.id === id);
  if (idx === -1) return res.status(404).json({ error: 'not_found' });
  const fileMeta = u.pending.splice(idx,1)[0];
  // move file on disk from pending -> approved
  const from = path.join(PENDING, fileMeta.storedName);
  const to = path.join(APPROVED, fileMeta.storedName);
  if (fs.existsSync(from)) fs.moveSync(from, to, { overwrite: true });
  u.files = u.files || [];
  u.files.push(fileMeta);
  writeUsers(users);
  res.json({ ok: true });
});

// Reject a pending file (delete)
app.post('/api/reject', requireLogin, (req, res) => {
  const { id } = req.body;
  if (!id) return res.status(400).json({ error: 'missing_id' });
  const users = readUsers();
  const username = req.session.user;
  const u = users[username];
  const idx = (u.pending || []).findIndex(p => p.id === id);
  if (idx === -1) return res.status(404).json({ error: 'not_found' });
  const [fileMeta] = u.pending.splice(idx,1);
  const filePath = path.join(PENDING, fileMeta.storedName);
  if (fs.existsSync(filePath)) fs.removeSync(filePath);
  writeUsers(users);
  res.json({ ok: true });
});

// Download approved file (only if it belongs to logged-in user)
app.get('/download/:storedName', requireLogin, (req, res) => {
  const users = readUsers();
  const username = req.session.user;
  const u = users[username];
  const storedName = req.params.storedName;
  const found = (u.files || []).find(f => f.storedName === storedName);
  if (!found) return res.status(404).send('File not found or not authorized.');
  const filePath = path.join(APPROVED, storedName);
  if (!fs.existsSync(filePath)) return res.status(404).send('File missing.');
  res.download(filePath, found.filename);
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
