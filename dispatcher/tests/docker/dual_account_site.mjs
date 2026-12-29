// Loopback-only target in a disposable, network-disabled Worker.
import http from 'node:http';
import {randomUUID} from 'node:crypto';
import {main} from '/opt/cyberagent-browser/browser-service-server.mjs';

const sessions = new Map();
const objects = new Map();
const server = http.createServer(async (req, res) => {
  const id = (req.headers.cookie || '').match(/(?:^|; )sid=([\w-]+)/)?.[1];
  const actor = sessions.get(id);
  function json(status, body) {
    res.writeHead(status, {'Content-Type': 'application/json', 'Cache-Control': 'no-store'});
    res.end(JSON.stringify(body));
  }
  if (req.url === '/' && req.method === 'GET') {
    res.writeHead(200, {'Content-Type': 'text/html'});
    res.end('<title>Fixture login</title><form action="/login" method="post" style="margin:32px"><label>User <input name="user" autofocus></label><label>Password <input name="pass" type="password"></label><button>Sign in</button></form>');
  } else if (req.url === '/login' && req.method === 'POST') {
    let body = '';
    for await (const chunk of req) body += chunk;
    const form = new URLSearchParams(body), user = form.get('user');
    if (!['alice', 'bob'].includes(user) || form.get('pass') !== user + '-fixture') return json(401, {error:'invalid'});
    const token = randomUUID();
    sessions.set(token, user);
    res.writeHead(303, {Location: '/me', 'Set-Cookie': 'sid=' + token + '; Path=/; HttpOnly; SameSite=Strict'});
    res.end();
  } else if (!actor) json(401, {error:'anonymous'});
  else if (req.url === '/me') json(200, {actor});
  else if (req.url === '/objects' && req.method === 'POST') {
    const object = '/objects/' + randomUUID();
    objects.set(object, actor);
    json(201, {object, service: actor});
  } else if (objects.has(req.url)) {
    if (objects.get(req.url) === actor) json(200, {service:actor, value:'private fixture'});
    else json(403, {error:'forbidden'});
  } else json(404, {error:'missing'});
});
await new Promise(resolve => server.listen(18721, '127.0.0.1', resolve));
await main();
