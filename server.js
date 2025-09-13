require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const sqlite3 = require('sqlite3').verbose();
const fs = require('fs');
const path = require('path');
const multer = require('multer');

const app = express();
app.use(cors());
app.use(express.json());

const SECRET = process.env.JWT_SECRET || 'dev_secret_change_this';
const PORT = process.env.PORT || 5000;

// DB setup
const dbfile = path.join(__dirname, 'data.db');
const db = new sqlite3.Database(dbfile);
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, password TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
});

// uploads
const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => cb(null, Date.now() + '-' + file.originalname.replace(/\s+/g,'_'))
});
const upload = multer({ storage });

function genToken(user){ return jwt.sign({ id: user.id, email: user.email, name: user.name }, SECRET, { expiresIn: '7d' }); }
function authMiddleware(req,res,next){
  const h = req.headers.authorization;
  if(!h) return res.status(401).json({ error: 'Missing token' });
  const token = h.split(' ')[1];
  try { const data = jwt.verify(token, SECRET); req.user = data; next(); } catch(err){ return res.status(401).json({ error: 'Invalid token' }); }
}

// Auth endpoints
app.post('/api/auth/register', async (req,res)=>{
  const { name, email, password } = req.body;
  if(!name||!email||!password) return res.status(400).json({ error: 'Missing fields' });
  try {
    const hashed = await bcrypt.hash(password,10);
    db.run('INSERT INTO users(name,email,password) VALUES(?,?,?)', [name,email,hashed], function(err){
      if(err) return res.status(400).json({ error: err.message });
      const user = { id: this.lastID, name, email };
      const token = genToken(user);
      res.json({ user, token });
    });
  } catch(err){ res.status(500).json({ error: err.message }); }
});

app.post('/api/auth/login', (req,res)=>{
  const { email, password } = req.body;
  if(!email||!password) return res.status(400).json({ error: 'Missing fields' });
  db.get('SELECT id,name,email,password FROM users WHERE email = ?', [email], async (err,row)=>{
    if(err) return res.status(500).json({ error: err.message });
    if(!row) return res.status(400).json({ error: 'Invalid credentials' });
    const ok = await bcrypt.compare(password, row.password || '');
    if(!ok) return res.status(400).json({ error: 'Invalid credentials' });
    const user = { id: row.id, name: row.name, email: row.email };
    const token = genToken(user);
    res.json({ user, token });
  });
});

// Protected content: BCA content file
app.get('/api/content', authMiddleware, (req,res)=>{
  const p = path.join(__dirname, '..', 'content', 'BCA_content.md');
  if(fs.existsSync(p)) res.sendFile(p);
  else res.status(404).send('Content not found');
});

// Examples list (protected)
const examples = [
  { id: 'calculator', title: 'Calculator', description: 'Simple calculator (add,sub,mul,div)', source: `<!doctype html><html><body style="font-family:Arial;padding:10px"><h3>Calculator</h3><input id="a" placeholder="Number A"/><input id="b" placeholder="Number B"/><br/><button onclick="runOp('+')">Add</button><button onclick="runOp('-')">Subtract</button><button onclick="runOp('*')">Multiply</button><button onclick="runOp('/')">Divide</button><div id="out" style="margin-top:12px;font-weight:bold"></div><script>function runOp(op){var a=parseFloat(document.getElementById('a').value||0);var b=parseFloat(document.getElementById('b').value||0);var res=0;if(op=='+')res=a+b;else if(op=='-')res=a-b;else if(op=='*')res=a*b;else if(op=='/')res=(b===0? 'Infinity' : a/b);document.getElementById('out').textContent='Result: '+res;}</script></body></html>` },
  { id: 'todo', title: 'To-Do', description: 'Simple ToDo using localStorage', source: `<!doctype html><html><body style="font-family:Arial;padding:10px"><h3>ToDo</h3><input id="t" placeholder="New task"/><button onclick="add()">Add</button><ul id="list"></ul><script>function render(){var items=JSON.parse(localStorage.getItem('todo-v1')||'[]');var ul=document.getElementById('list');ul.innerHTML='';items.forEach((it,idx)=>{var li=document.createElement('li');li.textContent=it;var btn=document.createElement('button');btn.textContent='Delete';btn.style.marginLeft='8px';btn.onclick=function(){items.splice(idx,1);localStorage.setItem('todo-v1',JSON.stringify(items));render();};li.appendChild(btn);ul.appendChild(li);});}function add(){var t=document.getElementById('t').value;if(!t)return;var items=JSON.parse(localStorage.getItem('todo-v1')||'[]');items.push(t);localStorage.setItem('todo-v1',JSON.stringify(items));document.getElementById('t').value='';render();}render();</script></body></html>` },
  { id: 'editor', title: 'Live Editor', description: 'Shows HTML/CSS/JS with console logs', source: `<!doctype html><html><body style="font-family:Arial;padding:10px"><h3>Live Editor Demo</h3><p>Open browser console to see logs.</p><script>console.log('Editor loaded');</script></body></html>` }
];

app.get('/api/examples', authMiddleware, (req,res)=>{ res.json(examples); });

// Upload (protected)
app.post('/api/upload', authMiddleware, upload.single('file'), (req,res)=>{
  if(!req.file) return res.status(400).json({ error: 'No file' });
  res.json({ message: 'Uploaded', file: { filename: req.file.filename, original: req.file.originalname, path: '/uploads/' + req.file.filename } });
});

// Serve uploads statically
app.use('/uploads', express.static(UPLOAD_DIR));

app.get('/', (req,res)=> res.send('Auth backend running'));

app.listen(PORT, ()=> console.log('Server listening on', PORT));
