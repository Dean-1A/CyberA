// Disposable Chromium account flow; all contacts, passwords and OTPs are invented.
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {BrowserService} from './browser-service-core.mjs';
import {createBetterWrightBackend} from './browser-service-backend.mjs';
import {browserRequest} from './shared-extension.mjs';
assert.equal(process.env.CYBER_AGENT_BROWSER_FIXTURE,'1');
const root=await fs.mkdtemp(path.join(os.tmpdir(),'auto-auth-'));
const project='proj_'+randomUUID().replaceAll('-','');
const run={project_id:project,run_id:project+'/g001/execute/i001',attempt:1};
const privateValues={phone:'13800001234',email:'fixture@example.test',password:'Aa9!fixture-saved-password'};
let codes=0,origin,epoch;
// Accounts already exist: sign-up is an operator takeover, never an agent fill.
const accounts=new Set([privateValues.phone,privateValues.email]),sessions=new Map(),events=[];
const service=new BrowserService({backendFactory:info=>createBetterWrightBackend(info,{CYBER_AGENT_BROWSER_STATE_ROOT:root,CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX:'disabled'}),log:event=>events.push(event)});
const page=mode=>`<title>${mode}</title><input id="phone"><input id="email"><input id="password" type="password"><input id="otp"><button id="send" onclick="fetch('/send',{method:'POST'}).then(()=>window.sent=true)">Send code</button><button id="submit" onclick="fetch('/finish',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode:'${mode}',phone:document.querySelector('#phone').value,email:document.querySelector('#email').value,password:document.querySelector('#password').value,otp:document.querySelector('#otp').value})}).then(r=>r.json()).then(r=>window.finished=r)">Continue</button>`;
const site=http.createServer(async(req,res)=>{
 const chunks=[];for await(const chunk of req)chunks.push(chunk);const raw=Buffer.concat(chunks).toString();
 if(req.url==='/worker/browser'){
  assert.equal(req.headers.authorization,'Bearer fixture-worker');
  for(const secret of [...Object.values(privateValues),'123456'])assert(!raw.includes(secret),'public browser arguments cannot contain private values');
  const body=JSON.parse(raw),args=body.arguments.arguments;
  if(args.fill_account){const fill=args.fill_account;assert.equal(fill.site,origin);body.arguments.arguments={private_fill:{...fill,value:privateValues[fill.field]}};}
  const receipt=await service.dispatch({...run,...body});res.setHeader('Content-Type','application/json');res.end(JSON.stringify(receipt));return;
 }
 if(req.url==='/send'){codes++;res.end('{}');return;}
 if(req.url==='/finish'){
  const body=JSON.parse(raw);if(body.mode==='password-login')assert.equal(body.password,privateValues.password);else assert.equal(body.otp,'123456');const identity=body.phone||body.email;
  assert(accounts.has(identity));
  const sid=randomUUID();sessions.set(sid,identity);res.setHeader('Set-Cookie',`sid=${sid}; HttpOnly; Path=/; SameSite=Lax`);res.setHeader('Content-Type','application/json');res.end('{"authenticated":true}');return;
 }
 if(req.url==='/me'){res.setHeader('Content-Type','application/json');res.end(JSON.stringify({user:sessions.has(req.headers.cookie?.match(/sid=([^;]+)/)?.[1])?'fixture-user':null}));return;}
 if(req.url==='/logout'){res.setHeader('Set-Cookie','sid=; Max-Age=0; Path=/');res.end('logout');return;}
 res.setHeader('Content-Type','text/html');res.end(page(req.url==='/password-login'?'password-login':'login'));
});
await new Promise(resolve=>site.listen(0,'127.0.0.1',resolve));origin='http://127.0.0.1:'+site.address().port;
const command=async(operation,args={},extra={})=>{const r=await service.dispatch({...run,operation,epoch,request_id:randomUUID(),arguments:args,...extra});assert(r.ok,JSON.stringify(r));return r.result;};
const browser=async args=>{const r=await browserRequest({url:origin+'/worker/browser',token:'fixture-worker',runId:run.run_id,attempt:1,epoch},'browser',args,randomUUID());assert(!r.isError,String(r.details?.error||r.details?.code||'browser failed'));return r;};
const code=async value=>browser({code:value});
const fill=async field=>{const r=await browser({fill_account:{site:origin,selector:'#'+field,field}});for(const secret of Object.values(privateValues))assert(!JSON.stringify(r).includes(secret));};
const verify=async()=>{const r=await code("return await page.evaluate(async()=>await (await fetch('/me')).json());");assert.equal(JSON.parse(r.content[0].text).result.user,'fixture-user');};
async function collaborate(){
 // The operator types the code in the takeover view; the agent only locates the field.
 const at=JSON.parse((await code("const b=await page.locator('#otp').boundingBox();return {x:b.x+b.width/2,y:b.y+b.height/2};")).content[0].text).result;
 const ticket=randomUUID();await command('takeover',{account:'A',ticket,expires_at:Date.now()/1000+120},{request_id:ticket});
 await command('human',{account:'A',ticket,action:'click',x:at.x,y:at.y});
 await command('human',{account:'A',ticket,action:'type',text:'123456'});
 await command('handback',{account:'A',ticket});
 await code("await page.locator('#submit').click();await page.waitForFunction(()=>window.finished);return await page.evaluate(()=>({authenticated:window.finished.authenticated}));");await verify();
}
try{
 epoch=(await command('claim',{}, {epoch:undefined})).epoch;
 await code(`await page.goto(${JSON.stringify(origin+'/login')});return true;`);
 await fill('phone');
 await code("await page.locator('#send').click();await page.waitForFunction(()=>window.sent);return {sent:true};");
 await collaborate();assert.equal(codes,1);
 await command('release');run.run_id=project+'/g001/execute/i002';epoch=(await command('claim',{}, {epoch:undefined})).epoch;
 await verify();assert.equal(codes,1,'reuse must not send another code');
 await code(`await page.goto(${JSON.stringify(origin+'/logout')});await page.goto(${JSON.stringify(origin+'/password-login')});return true;`);
 await fill('phone');await fill('password');
 await code("await page.locator('#submit').click();await page.waitForFunction(()=>window.finished);return await page.evaluate(()=>({authenticated:window.finished.authenticated}));");await verify();assert.equal(codes,1,'saved password login must not request OTP');
 await command('release');run.run_id=project+'/g001/execute/i003';epoch=(await command('claim',{}, {epoch:undefined})).epoch;await verify();
 await code(`await page.goto(${JSON.stringify(origin+'/logout')});await page.goto(${JSON.stringify(origin+'/login')});return true;`);
 await fill('email');await code("await page.locator('#send').click();await page.waitForFunction(()=>window.sent);return true;");await collaborate();assert.equal(codes,2);
 for(const secret of [...Object.values(privateValues),'123456'])assert(!JSON.stringify(events).includes(secret));
 console.log(JSON.stringify({fixture:'auto-auth',result:'PASS',codes,cases:['phone OTP login in operator takeover','verified session reuse across Run','saved password private fill without OTP','password session reuse across Run','email OTP login in operator takeover','no credentials in public request/result/browser service diagnostics']}));
}finally{await service.close();site.closeAllConnections();await new Promise(resolve=>site.close(resolve));await fs.rm(root,{recursive:true,force:true});}
