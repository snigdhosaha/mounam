// Run: node server.js   then open http://localhost:3000
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const TTL = 60 * 60 * 1000, MAX = 2000;
let records = [], last = 0; // memory only: a restart clears everything

function act(action, args = {}) {
  records = records.filter(r => Date.now() - r.t < TTL);
  if (action === 'records.create') {
    const key = args.idempotency_key;
    const old = key && records.find(r => r.key === key && r.collection === args.collection);
    if (old) return { id: old.id };
    last = Math.max(Date.now(), last + 1); // strictly increasing, keeps message order
    const rec = { id: crypto.randomUUID(), key, collection: args.collection, value: args.value,
                  t: last, created_at: new Date(last).toISOString() };
    records.push(rec);
    if (records.length > MAX) records.shift();
    return { id: rec.id };
  }
  if (action === 'records.list') {
    return { records: records.filter(r => r.collection === args.collection).slice(-500)
      .map(({ id, value, created_at }) => ({ id, value, created_at })) };
  }
  if (action === 'records.delete') {
    records = records.filter(r => r.id !== args.id);
    return true;
  }
  throw new Error('unknown action');
}

http.createServer((req, res) => {
  const url = req.url.split('?')[0];
  const send = (code, body, type = 'application/json') => {
    res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store' });
    res.end(body);
  };
  if (req.method === 'GET' && (url === '/' || url === '/index.html'))
    return send(200, fs.readFileSync(path.join(__dirname, 'index.html')), 'text/html; charset=utf-8');
  if (req.method === 'POST' && url === '/actions') {
    let body = '';
    req.on('data', c => { body += c; if (body.length > 16384) req.destroy(); });
    req.on('end', () => {
      try { const { action, args } = JSON.parse(body); send(200, JSON.stringify({ data: act(action, args) })); }
      catch (e) { send(400, JSON.stringify({ error: e.message })); }
    });
    return;
  }
  send(404, '{"error":"not found"}');
}).listen(PORT, () => console.log(`Mounam: http://localhost:${PORT}`));
