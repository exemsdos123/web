// server.js — Сервер «Прорыв» с хранением в Supabase
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const WebSocket = require('ws');
const { createClient } = require('@supabase/supabase-js');

const PORT = process.env.PORT || 3000;
const HTML_FILE = path.join(__dirname, 'index.html');
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '*';

// --- Supabase (ключи зашиты, но их можно переопределить через env) ---
const SUPABASE_URL =
  process.env.SUPABASE_URL || 'https://cwettmegsnszhelqvbjp.supabase.co';
const SUPABASE_KEY =
  process.env.SUPABASE_SERVICE_KEY ||
  'sb_publishable_FcwYsT_wjVHXXa56Swk-LA_zn1RFSwr';

const supabase = createClient(SUPABASE_URL, SUPABASE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false }
});

const hashPassword = (pass, salt) =>
  crypto.scryptSync(pass, salt, 64).toString('hex');
const makeSalt = () => crypto.randomBytes(16).toString('hex');
const makeToken = () => crypto.randomBytes(32).toString('hex');

// ===== HTTP-хелперы =====
function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise(resolve => {
    let body = '';
    req.on('data', c => (body += c));
    req.on('end', () => {
      try { resolve(JSON.parse(body || '{}')); }
      catch { resolve({}); }
    });
  });
}
async function authFromReq(req) {
  const h = req.headers.authorization || '';
  if (!h.startsWith('Bearer ')) return null;
  const token = h.slice(7);
  const { data, error } = await supabase
    .from('sessions')
    .select('user_id')
    .eq('token', token)
    .maybeSingle();
  if (error || !data) return null;
  return { userId: data.user_id, token };
}

// ===== HTTP-сервер =====
const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', ALLOWED_ORIGIN);
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') { res.writeHead(200); res.end(); return; }

  const url = new URL(req.url, `http://${req.headers.host}`);

  // --- healthcheck ---
  if (url.pathname === '/health') {
    return send(res, 200, { ok: true, ts: Date.now() });
  }

  // --- Регистрация ---
  if (url.pathname === '/api/register' && req.method === 'POST') {
    try {
      const { nickname, email, password } = await readBody(req);
      if (!nickname || !email || !password)
        return send(res, 400, { error: 'Заполните все поля' });
      if (!/^[A-Za-z0-9]{3,15}$/.test(nickname))
        return send(res, 400, { error: 'Никнейм: 3–15 латинских букв или цифр' });
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
        return send(res, 400, { error: 'Некорректный Email' });
      if (password.length < 8 || password.length > 20)
        return send(res, 400, { error: 'Пароль: от 8 до 20 символов' });

      const { data: eEx } = await supabase
        .from('users').select('id').eq('email', email).maybeSingle();
      if (eEx) return send(res, 400, { error: 'Email уже занят' });

      const { data: nEx } = await supabase
        .from('users').select('id').eq('nickname', nickname).maybeSingle();
      if (nEx) return send(res, 400, { error: 'Никнейм занят' });

      const salt = makeSalt();
      const userId = makeToken().slice(0, 12);
      const now = Date.now();

      const { error: uErr } = await supabase.from('users').insert({
        id: userId,
        nickname,
        email,
        salt,
        password_hash: hashPassword(password, salt),
        created_at: now
      });
      if (uErr) {
        console.error('insert user error:', uErr);
        return send(res, 500, { error: 'Ошибка регистрации' });
      }

      await supabase.from('profiles').insert({
        user_id: userId,
        nickname,
        elo: 1000,
        created_at: now
      });

      const token = makeToken();
      await supabase.from('sessions').insert({
        token,
        user_id: userId,
        created_at: now
      });

      return send(res, 200, {
        token,
        userId,
        nickname,
        profile: { nickname, elo: 1000 }
      });
    } catch (e) {
      console.error('register fatal:', e);
      return send(res, 500, { error: 'Внутренняя ошибка' });
    }
  }

  // --- Вход ---
  if (url.pathname === '/api/login' && req.method === 'POST') {
    try {
      const { email, password } = await readBody(req);
      if (!email || !password)
        return send(res, 400, { error: 'Заполните все поля' });

      const { data: user } = await supabase
        .from('users').select('*').eq('email', email).maybeSingle();
      if (!user || hashPassword(password, user.salt) !== user.password_hash)
        return send(res, 400, { error: 'Неверный Email или пароль' });

      const { data: profile } = await supabase
        .from('profiles').select('*').eq('user_id', user.id).maybeSingle();

      const token = makeToken();
      await supabase.from('sessions').insert({
        token, user_id: user.id, created_at: Date.now()
      });

      return send(res, 200, {
        token,
        userId: user.id,
        nickname: user.nickname,
        profile: profile
          ? { nickname: profile.nickname, elo: profile.elo }
          : { nickname: user.nickname, elo: 1000 }
      });
    } catch (e) {
      console.error('login fatal:', e);
      return send(res, 500, { error: 'Внутренняя ошибка' });
    }
  }

  // --- Проверка сессии ---
  if (url.pathname === '/api/me' && req.method === 'GET') {
    try {
      const sess = await authFromReq(req);
      if (!sess) return send(res, 401, { error: 'Не авторизован' });

      const { data: user } = await supabase
        .from('users').select('id, nickname').eq('id', sess.userId).maybeSingle();
      if (!user) return send(res, 401, { error: 'Пользователь не найден' });

      const { data: profile } = await supabase
        .from('profiles').select('*').eq('user_id', user.id).maybeSingle();

      return send(res, 200, {
        userId: user.id,
        nickname: user.nickname,
        profile: profile
          ? { nickname: profile.nickname, elo: profile.elo }
          : { nickname: user.nickname, elo: 1000 }
      });
    } catch (e) {
      console.error('me fatal:', e);
      return send(res, 500, { error: 'Внутренняя ошибка' });
    }
  }

  // --- Сохранение профиля ---
  if (url.pathname === '/api/profile' && req.method === 'POST') {
    try {
      const sess = await authFromReq(req);
      if (!sess) return send(res, 401, { error: 'Не авторизован' });
      const body = await readBody(req);
      if (!body.profile) return send(res, 400, { error: 'Нет профиля' });

      const patch = {};
      if (typeof body.profile.elo === 'number') patch.elo = body.profile.elo;
      if (typeof body.profile.nickname === 'string') patch.nickname = body.profile.nickname;

      if (Object.keys(patch).length) {
        await supabase.from('profiles').update(patch).eq('user_id', sess.userId);
      }
      return send(res, 200, { ok: true });
    } catch (e) {
      console.error('profile fatal:', e);
      return send(res, 500, { error: 'Внутренняя ошибка' });
    }
  }

  // --- Выход ---
  if (url.pathname === '/api/logout' && req.method === 'POST') {
    try {
      const h = req.headers.authorization || '';
      if (h.startsWith('Bearer ')) {
        await supabase.from('sessions').delete().eq('token', h.slice(7));
      }
    } catch (e) { /* ignore */ }
    return send(res, 200, { ok: true });
  }

  // --- Главная страница ---
  if (url.pathname === '/' || url.pathname === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    fs.createReadStream(HTML_FILE).pipe(res);
    return;
  }

  res.writeHead(404); res.end('Not found');
});

// ===== WebSocket: пересылка между комнатами (без изменений) =====
const wss = new WebSocket.Server({ server });
const rooms = new Map();

wss.on('connection', (ws) => {
  ws.room = null;
  ws.userId = null;

  ws.on('message', (raw) => {
    let data;
    try { data = JSON.parse(raw); } catch { return; }

    if (data.type === 'join' && data.room) {
      if (ws.room && rooms.has(ws.room)) rooms.get(ws.room).delete(ws);
      ws.room = data.room;
      ws.userId = data.userId || null;
      if (!rooms.has(ws.room)) rooms.set(ws.room, new Set());
      rooms.get(ws.room).add(ws);
      return;
    }

    if (ws.room && rooms.has(ws.room)) {
      const msg = JSON.stringify(data);
      rooms.get(ws.room).forEach(c => {
        if (c !== ws && c.readyState === WebSocket.OPEN) c.send(msg);
      });
    }
  });

  ws.on('close', () => {
    if (ws.room && rooms.has(ws.room)) {
      rooms.get(ws.room).delete(ws);
      if (rooms.get(ws.room).size === 0) rooms.delete(ws.room);
    }
  });
});

server.listen(PORT, () => {
  console.log(`🚀 Сервер запущен на порту ${PORT}`);
  console.log(`🗄️  Supabase: ${SUPABASE_URL}`);
});