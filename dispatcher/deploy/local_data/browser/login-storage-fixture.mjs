// Real Chromium, invented account data, loopback sites only. No platform Runs.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {playwright, trustedTarget} from './trusted-state.mjs';
import {launchDesktop} from './desktop-launch.mjs';
import {deadline} from './browser-service-protocol.mjs';
assert.equal(process.env.CYBER_AGENT_BROWSER_FIXTURE, '1');
const root = await fs.mkdtemp(path.join(os.tmpdir(), 'login-storage-'));
const desktop = process.env.CYBER_AGENT_BROWSER_LAUNCH_MODE === 'desktop'
  ? {launchMode:'desktop', headless:false, locale:'zh-CN', timezoneId:'Asia/Shanghai'} : {};
let origin, childOrigin;
const site = http.createServer((req, res) => {
  res.setHeader('Content-Type', 'text/html');
  if (req.url === '/login') res.setHeader('Set-Cookie', 'sid=fixture-login; Path=/; HttpOnly; SameSite=Lax');
  if (req.url === '/me') {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({user:req.headers.cookie?.includes('sid=fixture-login')?'fixture-user':null}));
  } else if (req.url === '/frame') res.end('<script>window.bootToken=sessionStorage.getItem("nonce")</script>');
  else res.end('<script>window.bootToken=sessionStorage.getItem("token")</script><iframe src="'+childOrigin+'/frame"></iframe>');
});
await new Promise(resolve => site.listen(0, '127.0.0.1', resolve));
origin = 'http://127.0.0.1:'+site.address().port;
childOrigin = 'http://localhost:'+site.address().port;
const proxy = http.createServer((req, res) => {
  const url = new URL(req.url);
  if (!['127.0.0.1','localhost'].includes(url.hostname)) {res.writeHead(403).end();return;}
  assert.equal(Number(url.port),site.address().port);
  const upstream=http.request({hostname:'127.0.0.1',port:site.address().port,path:url.pathname+url.search,method:req.method,headers:req.headers}, response => {
    res.writeHead(response.statusCode,response.headers);response.pipe(res);
  });
  upstream.on('error',()=>res.destroy());req.pipe(upstream);
});
await new Promise(resolve=>proxy.listen(0,'127.0.0.1',resolve));
const identity = {home:root,profile:'project-default',executablePath:'/opt/cyberagent-browser/chromium',chromiumArgs:['--no-sandbox'],...desktop};
const target = trustedTarget(identity);
const proxyUrl = 'http://127.0.0.1:' + proxy.address().port;
const connect = () => target.connect({proxyUrl});
async function browserPid(context) {
  const control = await context.browser().newBrowserCDPSession();
  try {
    const {processInfo} = await control.send('SystemInfo.getProcessInfo');
    const browser = processInfo.find(info => info.type === 'browser');
    assert(browser && browser.id > 1);
    return browser.id;
  } finally {
    await control.detach();
  }
}
const child = async page => {await page.waitForSelector('iframe');const f=await page.locator('iframe').elementHandle();return f.contentFrame();};
const writeDB = () => new Promise((resolve,reject)=>{
  const open=indexedDB.open('login-fixture',1);
  open.onupgradeneeded=()=>open.result.createObjectStore('auth');
  open.onsuccess=()=>{const db=open.result,tx=db.transaction('auth','readwrite');tx.objectStore('auth').put('indexed-login','token');tx.oncomplete=()=>{db.close();resolve(true);};tx.onerror=()=>reject(tx.error);};
  open.onerror=()=>reject(open.error);
});
const readDB = () => new Promise((resolve,reject)=>{
  const open=indexedDB.open('login-fixture',1);
  open.onsuccess=()=>{const db=open.result,request=db.transaction('auth').objectStore('auth').get('token');request.onsuccess=()=>{db.close();resolve(request.result);};request.onerror=()=>reject(request.error);};
  open.onerror=()=>reject(open.error);
});
try {
  await connect();let context=target.context();const a=context.pages()[0],b=await context.newPage();
  await a.goto(origin+'/login');await b.goto(origin+'/page');
  await a.evaluate(()=>{sessionStorage.setItem('token','tab-A');localStorage.setItem('shared','local-login');});
  await b.evaluate(()=>sessionStorage.setItem('token','tab-B'));
  await (await child(a)).evaluate(()=>sessionStorage.setItem('nonce','frame-A'));
  await (await child(b)).evaluate(()=>sessionStorage.setItem('nonce','frame-B'));
  await a.evaluate(writeDB);
  for(const partitionKey of ['https://a.test','https://b.test']) await context.addCookies([{name:'partitioned',value:partitionKey,domain:'idp.test',path:'/',httpOnly:true,secure:true,sameSite:'None',partitionKey}]);
  await target.checkpoint();
  const file=path.join(root,'project-default-session.json');
  const saved=JSON.parse(await fs.readFile(file,'utf8'));
  assert.equal(saved.tabs.length,2);assert.equal(saved.tabs[0].frames.length,2);
  assert.equal(saved.cookies.filter(c=>c.name==='partitioned').length,2);
  assert.equal((await fs.stat(file)).mode & 0o777,0o600);
  await target.close();await connect();context=target.context();
  assert.equal(context.pages().length,2);
  for(const [index,label] of [[0,'A'],[1,'B']]) {
    const page=context.pages()[index];await page.goto(origin+'/page');
    assert.equal(await page.evaluate(()=>window.bootToken),'tab-'+label,'token must exist before application scripts');
    assert.equal(await (await child(page)).evaluate(()=>window.bootToken),'frame-'+label,'iframe token is restored in the correct tab');
    assert.equal(await page.evaluate(async()=>(await (await fetch('/me')).json()).user),'fixture-user');
    assert.equal(await page.evaluate(()=>localStorage.getItem('shared')),'local-login');
    assert.equal(await page.evaluate(readDB),'indexed-login');
  }
  assert.equal((await context.cookies()).filter(c=>c.name==='partitioned').length,2);
  await context.pages()[0].evaluate(()=>sessionStorage.clear());
  await context.pages()[0].reload();
  assert.equal(await context.pages()[0].evaluate(()=>window.bootToken),null,'logout must not restore the old token');
  assert.equal(await context.pages()[1].evaluate(()=>sessionStorage.getItem('token')),'tab-B');
  // A completed handoff checkpoint also survives process loss before close().
  await target.checkpoint(context.pages()[1]);
  const crashed=context;
  const closed=new Promise(resolve=>crashed.once('close',resolve));
  process.kill(await browserPid(crashed), 'SIGKILL');
  await deadline(closed,10000,'backend_unavailable');
  await connect();context=target.context();
  const resumed=context.pages()[1];await resumed.goto(origin+'/page');
  assert.equal(await resumed.evaluate(()=>window.bootToken),'tab-B');
  assert.equal(await (await child(resumed)).evaluate(()=>window.bootToken),'frame-B');
  assert.equal(await resumed.evaluate(async()=>(await (await fetch('/me')).json()).user),'fixture-user');
  assert.equal(await resumed.evaluate(readDB),'indexed-login');
  assert.equal(await resumed.evaluate(()=>localStorage.getItem('shared')),'local-login');
  await context.clearCookies();await target.checkpoint();
  assert.deepEqual(JSON.parse(await fs.readFile(file,'utf8')).cookies,[],'deleted cookies replace the older checkpoint');
  const importedTarget=trustedTarget({home:path.join(root,'imported'),profile:'isolated',executablePath:'/opt/cyberagent-browser/chromium',chromiumArgs:['--no-sandbox'],...desktop},{
    cookies:[],origins:[{origin,localStorage:[{name:'imported-user',value:'snapshot-user'}]}],
    sessions:{[origin]:{token:'snapshot-token'}},source:{page_url:origin+'/page'},
  });
  try {
    await importedTarget.connect({proxyUrl:'http://127.0.0.1:'+proxy.address().port});
    const page=importedTarget.context().pages()[0];await page.goto(origin+'/page');
    assert.equal(await page.evaluate(()=>window.bootToken),'snapshot-token');
    assert.equal(await page.evaluate(()=>localStorage.getItem('imported-user')),'snapshot-user');
    await page.evaluate(()=>{sessionStorage.clear();localStorage.clear();});await page.reload();
    assert.equal(await page.evaluate(()=>window.bootToken),null);
    assert.equal(await page.evaluate(()=>localStorage.getItem('imported-user')),null);
  } finally {await importedTarget.close();}

  // A directory at the checkpoint path forces the atomic rename to fail.
  await fs.rm(file, {force: true});
  await fs.mkdir(file);
  try {
    await assert.rejects(target.close(), {code: 'backend_unavailable'});
    assert.throws(() => target.context(), /Browser not started/,
      'checkpoint failure must still close the browser context');
  } finally {
    await fs.rmdir(file);
  }
  if (desktop.launchMode === 'desktop') {
    const launched = await launchDesktop(identity, path.join(root, 'stalled'), proxyUrl, playwright().chromium);
    let pid;
    try {
      pid = await browserPid(launched.context);
      process.kill(pid, 'SIGSTOP');
      await deadline(launched.close(), 8000);
      assert.throws(() => process.kill(pid, 0), {code:'ESRCH'});
    } finally {
      // Let a broken implementation finish so a failed assertion cannot leak Chromium.
      if (pid) {
        try { process.kill(pid, 'SIGCONT'); }
        catch (error) { if (error.code !== 'ESRCH') throw error; }
      }
      await deadline(launched.close(), 5000);
    }
    if (!process.env.DISPLAY) {
      for (const entry of await fs.readdir('/proc')) {
        if (!/^\d+$/.test(entry)) continue;
        const name = await fs.readFile(`/proc/${entry}/comm`, 'utf8').catch(() => '');
        assert.notEqual(name.trim(), 'Xvfb', 'desktop close leaked its virtual display');
      }
    }
  }
  console.log(JSON.stringify({fixture:'login-storage',result:'PASS',cases:['HttpOnly cookie','partitioned cookies','separate same-origin tabs','cross-origin iframe storage','state before application scripts','localStorage','IndexedDB','checkpoint before close','logout does not rehydrate','cookie deletion','checkpoint survives browser process crash','explicit snapshot logout does not rehydrate localStorage or sessionStorage','checkpoint failure closes the browser', ...(desktop.launchMode === 'desktop' ? ['stalled Chromium and Xvfb are reaped'] : [])]}));
} finally {
  await target.close();site.closeAllConnections();proxy.closeAllConnections();
  await Promise.all([new Promise(resolve=>site.close(resolve)),new Promise(resolve=>proxy.close(resolve))]);
  await fs.rm(root,{recursive:true,force:true});
}
