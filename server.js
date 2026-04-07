require('dotenv').config();
const http = require('http');
const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const path = require('path');

const { migrate } = require('./db/migrate');
const { ensureDefaultAdmin } = require('./db/ensureDefaultAdmin');
const { pool } = require('./db/pool');

const authRoutes = require('./routes/auth');
const usersRoutes = require('./routes/users');
const snykRoutes = require('./routes/snyk');
const githubRoutes = require('./routes/github');
const aiRoutes = require('./routes/ai');
const teamRoutes = require('./routes/team');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const PORT_RETRY_MAX = Math.min(
  20,
  Math.max(0, parseInt(process.env.PORT_RETRY_MAX || '10', 10) || 10)
);

app.disable('x-powered-by');

app.use(
  cors({
    origin: process.env.CORS_ORIGIN || true,
    credentials: true,
  })
);
app.use(cookieParser());
app.use(express.json({ limit: process.env.JSON_BODY_LIMIT || '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.use('/api/auth', authRoutes);
app.use('/api/users', usersRoutes);
app.use('/api/snyk', snykRoutes);
app.use('/api/github', githubRoutes);
app.use('/api/ai', aiRoutes);
app.use('/api/team', teamRoutes);

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.use((err, req, res, next) => {
  console.error('Sunucu hatası:', err.message);
  res.status(500).json({ error: err.message || 'Sunucu hatası oluştu' });
});

async function start() {
  if (pool) {
    try {
      await migrate();
      await ensureDefaultAdmin();
    } catch (e) {
      console.error('[db] Migrasyon hatası:', e.message);
      process.exit(1);
    }
  } else {
    console.error('[db] DATABASE_URL tanımlı değil — çıkılıyor.');
    process.exit(1);
  }

  listenWithPortFallback(PORT, PORT_RETRY_MAX);
}

function listenWithPortFallback(port, attemptsLeft) {
  const server = http.createServer(app);

  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE' && attemptsLeft > 0) {
      const next = port + 1;
      console.warn(`[port] ${port} kullanımda, ${next} deneniyor...`);
      listenWithPortFallback(next, attemptsLeft - 1);
      return;
    }
    if (err.code === 'EADDRINUSE') {
      console.error(
        `[port] ${port} kullanımda ve yedek port denemesi tükendi.`
      );
      console.error(
        `Çözüm: çalışan süreci durdurun (lsof -i :${port} -t | xargs kill) veya PORT=3001 npm start`
      );
      process.exit(1);
      return;
    }
    console.error('Sunucu dinleme hatası:', err.message);
    process.exit(1);
  });

  server.listen(port, () => {
    const addr = server.address();
    const p = typeof addr === 'object' && addr ? addr.port : port;
    console.log(`Sunucu çalışıyor: http://localhost:${p}`);
  });
}

start();
