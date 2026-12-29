// Pinned Pi extension loader + real Undici, loopback only, no provider calls.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {mkdtempSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import http from 'node:http';
import {spawn} from 'node:child_process';

const root=process.argv[2];
const runtime=process.argv[3];
assert.ok(root && runtime, 'usage: node fixture.mjs PI_PACKAGE_ROOT EXTENSION_DIR');
const require=createRequire(join(root,'package.json'));
const undici=require('undici');
const {loadExtensions}=await import(root+'/dist/core/extensions/loader.js');
const {configureHttpDispatcher}=await import(root+'/dist/core/http-dispatcher.js');
const requests=[];
let proxyRequests=0;
const gateway=http.createServer(async(req,res)=>{
 let body='';for await(const part of req)body+=part;
 requests.push({path:req.url,body:JSON.parse(body)});
 const chunk={id:'fixture',object:'chat.completion.chunk',created:1,model:'fixture-model'};
 const encoded=[{...chunk,choices:[{index:0,delta:{role:'assistant',content:'OK'},finish_reason:null}]},{...chunk,choices:[{index:0,delta:{},finish_reason:'stop'}]}].map(x=>'data: '+JSON.stringify(x)+'\n\n').join('')+'data: [DONE]\n\n';
 res.writeHead(200,{'content-type':'text/event-stream','content-length':Buffer.byteLength(encoded)});res.end(encoded);
});
const proxy=http.createServer((req,res)=>{proxyRequests++;res.writeHead(407,{'content-length':0});res.end();});
proxy.on('connect',(req,socket)=>{proxyRequests++;socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n');});
const listen=server=>new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
await listen(gateway);await listen(proxy);
const url='http://127.0.0.1:'+gateway.address().port+'/v1';
for(const key of ['http_proxy','https_proxy','no_proxy'])delete process.env[key];
Object.assign(process.env,{HTTP_PROXY:'http://127.0.0.1:'+proxy.address().port,HTTPS_PROXY:'http://127.0.0.1:'+proxy.address().port,NO_PROXY:'',PI_API:'openai-completions',PI_BASE_URL:url,PI_MODEL:'fixture-model',PI_API_KEY:'fixture-model-secret',PI_THINKING:'off'});
configureHttpDispatcher();
const originalFetch=globalThis.fetch;
const originalDispatcher=undici.getGlobalDispatcher();
const Agent=undici.Agent;
const modelAgentOptions=[];
undici.Agent=class ModelAgentSpy extends Agent {
 constructor(options){super(options);modelAgentOptions.push(options);}
};
const proxyEnv=Object.fromEntries(['HTTP_PROXY','HTTPS_PROXY','NO_PROXY','http_proxy','https_proxy','no_proxy'].map(k=>[k,process.env[k]]));
const directory=mkdtempSync(join(tmpdir(),'pi-model-proxy-'));
const probe=join(directory,'probe.ts');
writeFileSync(probe,`
import assert from 'node:assert/strict';
import {modelTransportFetch} from '${runtime}/model-transport.ts';
export default async function () {
 const calls=[];
 const base=async(input,init)=>{calls.push({input,init});return new Response('OK');};
 assert.equal(modelTransportFetch(base,'inherit'),base);
 assert.throws(()=>modelTransportFetch(base,'invalid'),/invalid PI_MODEL_PROXY_POLICY/);
 const input=new Request('http://fixture.invalid/only-model');
 const signal=new AbortController().signal;
 const headers={authorization:'Bearer fixture-secret'};
 const body='unchanged payload';
 const first=modelTransportFetch(base,'direct');
 const second=modelTransportFetch(base,'direct');
 await first(input,{method:'POST',body,headers,signal,dispatcher:{not:'direct'}});
 await second(input,{method:'POST',body,headers,signal});
 assert.equal(calls[0].input,input);
 for(const c of calls){assert.equal(c.init.body,body);assert.equal(c.init.headers,headers);assert.equal(c.init.signal,signal);assert.equal(c.init.method,'POST');assert.equal(typeof c.init.dispatcher.dispatch,'function');}
 assert.equal(calls[0].init.dispatcher,calls[1].init.dispatcher);
}
`);
try{
 const probeResult=await loadExtensions([probe],directory);
 assert.deepEqual(probeResult.errors,[],JSON.stringify(probeResult.errors));
 assert.equal(probeResult.extensions.length,1);
 const result=await loadExtensions([runtime+'/provider.ts'],directory);
 assert.deepEqual(result.errors,[],JSON.stringify(result.errors));
 const registration=result.runtime.pendingProviderRegistrations.find(x=>x.name==='agent-dispatcher');
 assert.ok(registration);
 const config=registration.config;
 const model={...config.models[0],api:config.api,baseUrl:config.baseUrl,provider:'agent-dispatcher'};
 const context={messages:[{role:'user',content:'Reply OK',timestamp:Date.now()}],tools:[]};
 const run=async policy=>{
  if(policy===undefined)delete process.env.PI_MODEL_PROXY_POLICY;else process.env.PI_MODEL_PROXY_POLICY=policy;
  return await config.streamSimple(model,context,{apiKey:'fixture-model-secret',reasoning:'off'}).result();
 };
 const inherited=await run(undefined);
 assert.equal(inherited.stopReason,'error');assert.equal(requests.length,0);assert.ok(proxyRequests>0);
 const proxyBeforeDirect=proxyRequests;
 const direct=await run('direct');
 assert.notEqual(direct.stopReason,'error',direct.errorMessage);assert.equal(requests.length,1);assert.equal(proxyRequests,proxyBeforeDirect);
 assert.equal(requests[0].path,'/v1/chat/completions');
 assert.equal(requests[0].body.model,'fixture-model');assert.equal(requests[0].body.stream,true);
 assert.ok(requests[0].body.messages.some(m=>m.role==='user'&&m.content==='Reply OK'));
 assert.ok(modelAgentOptions.length>0);
 for(const options of modelAgentOptions)assert.deepEqual(options,{allowH2:false});
 assert.equal(globalThis.fetch,originalFetch);assert.equal(undici.getGlobalDispatcher(),originalDispatcher);
 assert.deepEqual(Object.fromEntries(Object.keys(proxyEnv).map(k=>[k,process.env[k]])),proxyEnv);
 await assert.rejects(()=>globalThis.fetch(url+'/business-tool'));
 assert.ok(proxyRequests>proxyBeforeDirect);assert.equal(requests.length,1);
 const cliResult=await new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,[join(root,'dist/cli.js'),'--mode','json','--no-extensions','--no-skills','--no-prompt-templates','--no-context-files','--no-builtin-tools','-e',runtime+'/provider.ts','--provider','agent-dispatcher','--model','fixture-model','--thinking','off','Reply OK'],{cwd:directory,env:{...process.env,HOME:directory,PI_CODING_AGENT_DIR:join(directory,'cli-agent'),PI_OFFLINE:'1',PI_TELEMETRY:'0',PI_MODEL_PROXY_POLICY:'direct'},stdio:['ignore','pipe','pipe']});
  let stdout='',stderr='';child.stdout.on('data',p=>stdout+=p);child.stderr.on('data',p=>stderr+=p);
  const timer=setTimeout(()=>{child.kill('SIGTERM');reject(new Error('offline Pi CLI deadline'));},30000);
  child.on('error',reject);child.on('close',code=>{clearTimeout(timer);resolve({code,stdout,stderr});});
 });
 assert.equal(cliResult.code,0,cliResult.stderr);
 const cliEvents=cliResult.stdout.split('\n').filter(line=>line.startsWith('{')).map(line=>JSON.parse(line));
 const assistant=cliEvents.filter(e=>e.type==='message_end'&&e.message?.role==='assistant').at(-1)?.message;
 assert.ok(assistant,cliResult.stdout);assert.notEqual(assistant.stopReason,'error',assistant.errorMessage);
 assert.equal(requests.length,2);assert.equal(proxyRequests>proxyBeforeDirect,true);
 console.log(JSON.stringify({passed:true,piPackageRoot:root,undici:require('undici/package.json').version,extensionLoader:true,actualPiCli:true,http2Disabled:true,defaultInheritUsesProxy:true,directModelSuccess:true,sameAgentReused:true,requestUnchanged:true,globalFetchUnchanged:true,globalDispatcherUnchanged:true,proxyEnvUnchanged:true,businessFetchStillUsesProxy:true}));
}finally{
 undici.Agent=Agent;
 gateway.closeAllConnections();proxy.closeAllConnections();
 await Promise.all([new Promise(r=>gateway.close(r)),new Promise(r=>proxy.close(r))]);
 await originalDispatcher.close();
}
