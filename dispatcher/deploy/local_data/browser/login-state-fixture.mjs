import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {BrowserService} from './browser-service-core.mjs';
import {createBetterWrightBackend} from './browser-service-backend.mjs';
import {runtimeIdentity} from './browser-identity.mjs';
assert.equal(process.env.CYBER_AGENT_BROWSER_FIXTURE, '1');
const baseline=process.argv.includes('--baseline');
const root=await fs.mkdtemp(path.join(os.tmpdir(),'login-state-'));
const project='proj_'+randomUUID().replaceAll('-','');
const run={project_id:project,run_id:project+'/g001/execute/i001',attempt:1};
const site=http.createServer((req,res)=>{
 res.setHeader('Content-Type','text/html');
 if(req.url==='/login'){res.setHeader('Set-Cookie','sid=fixture-user; HttpOnly; Path=/; SameSite=Lax');res.end('<script>localStorage.setItem("user","fixture-user");sessionStorage.setItem("token","fixture-session")</script><title>logged in</title>');}
 else if(req.url==='/me'){res.setHeader('Content-Type','application/json');res.end(JSON.stringify({user:req.headers.cookie?.includes('sid=fixture-user')?'fixture-user':null}));}
 else res.end('<title>fixture</title>');
});
await new Promise(r=>site.listen(0,'127.0.0.1',r));
const origin='http://127.0.0.1:'+site.address().port;
const service=new BrowserService({backendFactory:info=>createBetterWrightBackend(info,{CYBER_AGENT_BROWSER_STATE_ROOT:root,CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX:'disabled'}),log(){}});
let epoch;
const command=async(operation,args={},extra={})=>{const r=await service.dispatch({...run,operation,request_id:randomUUID(),epoch,arguments:args,...extra});assert.equal(r.ok,true,JSON.stringify(r));return r.result;};
const call=async(code)=>{const r=await command('call',{tool:'browser',arguments:{code}});assert.notEqual(r.isError,true,JSON.stringify(r));return JSON.parse(r.content[0].text).result;};
const read=()=>call(`return await page.evaluate(async()=>({url:location.href,user:(await (await fetch('/me',{credentials:'include'})).json()).user,local:localStorage.getItem('user'),session:sessionStorage.getItem('token')}));`);
try{
 epoch=(await command('claim',{}, {epoch:undefined})).epoch;
 await call(`await page.goto(${JSON.stringify(origin)});return true;`);
 const ticket=randomUUID();
 await command('takeover',{account:'A',ticket,expires_at:Date.now()/1000+120},{request_id:ticket});
 await command('human',{account:'A',ticket,action:'navigate',text:origin+'/login'});
 await command('handback',{account:'A',ticket});
 if (!baseline) {
   const home=runtimeIdentity({AGENT_DISPATCHER_RUN_ID:run.run_id,CYBER_AGENT_BROWSER_STATE_ROOT:root}).home;
   const checkpoint=JSON.parse(await fs.readFile(path.join(home,'project-default-session.json'),'utf8'));
   assert(checkpoint.cookies.some(cookie=>cookie.name==='sid'));
   assert(checkpoint.activeTab>=0,'handoff checkpoint retains the SDK-selected tab');
 }
 const first=await read();assert.equal(first.user,'fixture-user');assert.equal(first.session,'fixture-session');
 console.log(JSON.stringify({stage:'same-task-after-handback',...first}));
 await call(`await page.goto(${JSON.stringify(origin+'/other')});return true;`);
 const second=await read();assert.equal(second.user,'fixture-user');assert.equal(second.session,'fixture-session');
 console.log(JSON.stringify({stage:'same-task-after-navigation',...second}));
 await command('release');run.run_id=project+'/g001/execute/i002';epoch=(await command('claim',{}, {epoch:undefined})).epoch;
 const next=await read();assert.equal(next.user,'fixture-user');assert.equal(next.session,'fixture-session');
 console.log(JSON.stringify({stage:'next-task',...next}));
 const failed=await service.dispatch({...run,operation:'call',epoch,request_id:randomUUID(),arguments:{tool:'browser',arguments:{code:'await new Promise(()=>{});'}}});
 console.log(JSON.stringify({stage:'sdk-timeout',code:failed.error?.code}));
 const observed=await command('call',{tool:'browser',arguments:{observe:true}});
 console.log(JSON.stringify({stage:'after-recovery',...observed}));
 await command('release');run.run_id=project+'/g001/execute/i003';epoch=(await command('claim',{}, {epoch:undefined})).epoch;
 await call(`await page.goto(${JSON.stringify(origin+'/other')});return true;`);
 const recovered=await read();
 assert.equal(recovered.user,baseline?null:'fixture-user');assert.equal(recovered.session,baseline?null:'fixture-session');
 assert.equal(recovered.local,'fixture-user');
 console.log(JSON.stringify({stage:'post-recovery-next-task',...recovered,result:baseline?'BASELINE_LOST_LOGIN':'PASS'}));
}finally{await service.close();site.closeAllConnections();await new Promise(r=>site.close(r));await fs.rm(root,{recursive:true,force:true});}
