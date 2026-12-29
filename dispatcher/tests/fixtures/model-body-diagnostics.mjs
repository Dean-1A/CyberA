// Offline only: fake byte streams, no model or network calls.
import assert from 'node:assert/strict';
const {modelErrorFetch}=await import(process.env.MODEL_ERRORS_MODULE);
const encoder=new TextEncoder();
const mode=process.argv[2];
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const deferred=()=>{let resolve;const promise=new Promise(r=>resolve=r);return {promise,resolve};};
async function cancelled(done){let timer;try{await Promise.race([done.promise,new Promise((_,reject)=>timer=setTimeout(()=>reject(new Error('source cancel not forwarded')),1500))]);}finally{clearTimeout(timer);}}
const nl=mode==='normal-crlf'?'\r\n':'\n';
const event=value=>'data: '+JSON.stringify(value)+nl+nl;
const normal=event({id:'response-safe',choices:[{delta:{content:'PRIVATE_COMPLETION'}}]})+event({choices:[{finish_reason:'stop'}]})+'data: [DONE]'+nl+nl;
const socketError=()=>Object.assign(new Error('PRIVATE_ERROR https://proxy-user:proxy-password@proxy.invalid:8080'),{name:'SocketError',code:'UND_ERR_SOCKET',socket:{remoteAddress:'198.18.1.40',remotePort:15818,localAddress:'172.17.0.2',localPort:12345,bytesRead:901,bytesWritten:1801,headers:'PRIVATE_HEADERS',extra:'PRIVATE_BODY'}});
const bodyError=()=>new TypeError('PRIVATE_ERROR terminated',{cause:socketError()});
const startedRequest={method:'POST',headers:{Authorization:'Bearer '+process.env.PI_API_KEY},body:JSON.stringify({messages:[{role:'user',content:'PRIVATE_PROMPT'}],tools:[{description:'PRIVATE_TOOL_SCHEMA'}]})};
const url='https://url-user:URL_PRIVATE_PASSWORD@gateway.test/chat?secret=PRIVATE_QUERY';
const response=stream=>new Response(stream,{status:200,headers:{'content-type':'text/event-stream','set-cookie':'PRIVATE_COOKIE'}});
function bytesSource(raw,chunkSize=17){let offset=0;return new ReadableStream({pull(controller){if(offset===raw.length){controller.close();return;}const end=Math.min(offset+chunkSize,raw.length);controller.enqueue(raw.subarray(offset,end));offset=end;}},{highWaterMark:0});}

if(['normal','normal-crlf','oversize','sse-error','sse-event-error'].includes(mode)){
 let text=normal;
 if(mode==='oversize')text=event({choices:[{delta:{content:'PRIVATE_COMPLETION'+'x'.repeat(90*1024)}}]})+event({choices:[{finish_reason:'stop'}]})+'data: [DONE]\n\n';
 if(mode==='sse-error')text=event({error:{code:'vendor_failure',message:'PRIVATE_ERROR '+process.env.PI_API_KEY}});
 if(mode==='sse-event-error')text='event: error\ndata: '+JSON.stringify({message:'PRIVATE_ERROR'})+'\n\n';
 const raw=encoder.encode(text);
 const fetch=modelErrorFetch(async()=>response(bytesSource(raw,mode==='oversize'?181:17)));
 const out=await fetch(url,startedRequest);
 assert.equal(out.status,200);assert.deepEqual(Buffer.from(await out.arrayBuffer()),Buffer.from(raw));
}else if(mode==='body-error'||mode==='abort'){
 const original=mode==='abort'?new DOMException('PRIVATE_ERROR '+process.env.PI_API_KEY,'AbortError'):bodyError();
 const abort=new AbortController();let count=0,rawController;
 const raw=encoder.encode(event({choices:[{delta:{content:'PRIVATE_COMPLETION'}}]}));
 const stream=new ReadableStream({start(c){rawController=c;},async pull(c){if(!count++){c.enqueue(raw);return;}if(mode==='body-error'){await pause(45);c.error(original);}}},{highWaterMark:0});
 if(mode==='abort')abort.signal.addEventListener('abort',()=>rawController.error(original));
 const fetch=modelErrorFetch(async()=>response(stream));
 const out=await fetch(url,{...startedRequest,signal:abort.signal});const reader=out.body.getReader();
 assert.deepEqual(Buffer.from((await reader.read()).value),Buffer.from(raw));
 if(mode==='abort')abort.abort(original);
 await assert.rejects(reader.read(),error=>error===original);
}else if(['cancel','cancel-done','sse-error-cancel','backpressure'].includes(mode)){
 const done=deferred();const reason={private:'PRIVATE_CANCEL_REASON '+process.env.PI_API_KEY};let pulls=0;
 const raw=encoder.encode(mode==='sse-error-cancel'?event({error:{code:'vendor_failure',message:'PRIVATE_ERROR'}})+'data: [DONE]\n\n':mode==='cancel-done'?normal:event({choices:[{delta:{content:'PRIVATE_COMPLETION'}}]}));
 const stream=new ReadableStream({pull(c){pulls++;c.enqueue(raw);},cancel(value){assert.equal(value,reason);done.resolve();}},{highWaterMark:0});
 const fetch=modelErrorFetch(async()=>response(stream));const out=await fetch(url,startedRequest);
 await pause(5);assert.ok(pulls<=1,'observer must not read ahead of original pipeThrough');
 const reader=out.body.getReader();assert.deepEqual(Buffer.from((await reader.read()).value),Buffer.from(raw));
 await pause(5);assert.ok(pulls<=2,'at most one queued write after one consumer read');
 await reader.cancel(reason);await cancelled(done);
}else if(mode==='aggregate-error'){
 const leaf=()=>Object.assign(socketError(),{socket:{remoteAddress:'fe80::1%PRIVATE_BODY',remotePort:443,bytesRead:100}});
 const tree=depth=>depth?new AggregateError([tree(depth-1),tree(depth-1),tree(depth-1)],'PRIVATE_ERROR',{cause:leaf()}):leaf();
 const original=tree(4);original.code='UND_ERR_'+'X'.repeat(100000);
 const fetch=modelErrorFetch(async()=>{throw original;});await assert.rejects(fetch(url,startedRequest),error=>error===original);
}else if(mode==='fetch-error'){
 const proxy=Object.assign(new Error('Proxy response (407) !== 200 when HTTP Tunneling'),{name:'AbortError',code:'UND_ERR_ABORTED'});
 const original=new TypeError('PRIVATE_ERROR '+process.env.PI_API_KEY,{cause:new Error('PRIVATE_ERROR proxy-user proxy-password',{cause:proxy})});
 const fetch=modelErrorFetch(async()=>{throw original;});await assert.rejects(fetch(url,startedRequest),error=>error===original);
}else if(mode==='http-error-redaction'){
 const message='https://proxy-user:proxy-password@proxy.invalid proxy-user proxy-password Bearer '+process.env.PI_API_KEY+' Basic PRIVATE_BASIC';
 const fetch=modelErrorFetch(async()=>new Response(JSON.stringify({error:{message,code:'safe_code'}}),{status:403}));
 const out=await fetch(url,startedRequest);assert.equal(out.status,403);const data=await out.json();assert.ok(data.error.message.includes('[REDACTED]'));
}else throw new Error('unknown fixture mode');
