import assert from 'node:assert/strict';
import {test} from 'node:test';
import vm from 'node:vm';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {activePageBinding, saveSessionState, restoreSessionState} from './trusted-state.mjs';
async function fixture() {
  let callback, name;
  const page = label => {const frame={};return {label,mainFrame:()=>frame,isClosed:()=>false};};
  const a=page('A'),b=page('B');
  const context={exposeBinding:async (key,fn)=>{name=key;callback=fn;}};
  const resolve=await activePageBinding(context);
  const run=(current,{frame=current.mainFrame(),hook}={})=>async code=>{
    let args;
    const result=await vm.runInNewContext('(async()=>{'+code+'})()',{
      page:{evaluate:async (fn,argument)=>{args=argument;return fn(argument);}},
      window:{[name]:nonce=>callback({page:current,frame},nonce)},
    });
    if(hook)await hook(args);
    return {ok:true,result};
  };
  return {a,b,resolve,run,invoke:(source,nonce)=>callback(source,nonce)};
}
test('active-page binding resolves actual SDK selection, independently of page order or URL',async()=>{
  const f=await fixture();
  assert.equal(await f.resolve(f.run(f.a)),f.a);
  assert.equal(await f.resolve(f.run(f.b)),f.b);
  assert.equal(await f.resolve(f.run(f.a)),f.a);
});
test('page binding rejects guessed/replayed nonces and subframe calls',async()=>{
  const f=await fixture();let captured;
  assert.throws(()=>f.invoke({page:f.b,frame:f.b.mainFrame()},'guessed'),/Identity baseline/);
  await f.resolve(f.run(f.a,{hook:args=>{captured=args.nonce;}}));
  assert.throws(()=>f.invoke({page:f.b,frame:f.b.mainFrame()},captured),/Identity baseline/);
  await assert.rejects(f.resolve(f.run(f.a,{frame:{}})),/Identity baseline/);
  await assert.rejects(f.resolve(f.run(f.a,{hook:args=>f.invoke({page:f.b,frame:f.b.mainFrame()},args.nonce)})),/Identity baseline/);
});
test('a failed SDK receipt cannot establish an active page',async()=>{
  const f=await fixture();
  await assert.rejects(f.resolve(async code=>{await f.run(f.a)(code);return {ok:false,result:true};}),/Identity baseline/);
});

// Session checkpoints retain tabs, frames and full cookie partition identity.
const cookie = (value, extra = {}) => ({name:'sid',value,domain:'app.test',path:'/',expires:-1,httpOnly:true,secure:true,sameSite:'Lax',...extra});
async function sessionFile(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'service-session-test-'));
  t.after(() => fs.rm(root, {recursive:true,force:true}));
  return path.join(root, 'project-default-session.json');
}
const frame = (site, values) => ({url:()=>site+'/frame',evaluate:async()=>({site,values})});
const tab = (site, values, children=[]) => ({url:()=>site+'/page',frames:()=>[frame(site,values),...children]});
function restoreContext(cookies=[]) {
  const pages=[], scripts=[], imported=[];
  const createPage=()=>{
    const bindings=new Map();
    const page={
      exposeBinding:async(name,fn)=>bindings.set(name,fn),
      addInitScript:async(fn,args)=>{
        const script={page,fn,args,removed:false,bindings};scripts.push(script);
        return {dispose:async()=>{script.removed=true;}};
      },
    };
    pages.push(page);return page;
  };
  createPage();
  const context={pages:()=>pages,newPage:async()=>createPage(),cookies:async()=>cookies,addCookies:async c=>imported.push(...c)};
  const navigate=(page,site,values=new Map(),rootSite=null)=>{
    const storage={getItem:key=>values.get(key)??null,setItem:(k,v)=>values.set(k,v)};
    for(const script of scripts.filter(item=>item.page===page&&!item.removed)) {
      const parent=rootSite??script.args.topSite??site;
      const sandbox={location:{origin:site,ancestorOrigins:parent===site?[]:[parent]},sessionStorage:storage,
        localStorage:{getItem:()=>null,setItem:()=>{}},args:script.args};
      sandbox[script.args.binding]=nonce=>script.bindings.get(script.args.binding)({page,frame:{url:()=>site+'/frame'}},nonce);
      vm.runInNewContext('('+script.fn.toString()+')(args)',sandbox);
    }
    return values;
  };
  return {context,pages,scripts,imported,navigate};
}
test('checkpoint saves HttpOnly cookies and is consumed once',async t=>{
  const file=await sessionFile(t);
  await saveSessionState({storageState:async()=>({cookies:[cookie('private-session')]}),pages:()=>[tab('https://app.test',{token:'private-tab-token'})]},file);
  assert.equal((await fs.stat(file)).mode & 0o777,0o600);
  const f=restoreContext();await restoreSessionState(f.context,file);
  assert.deepEqual(f.imported,[cookie('private-session')]);
  assert.equal(f.navigate(f.pages[0],'https://app.test').get('token'),'private-tab-token');
  await assert.rejects(fs.stat(file),{code:'ENOENT'});
  const count=f.imported.length;await restoreSessionState(f.context,file);assert.equal(f.imported.length,count);
});
test('partitioned cookies are independent and newer cookies win within the same partition',async t=>{
  const file=await sessionFile(t);
  const a=cookie('saved-A',{partitionKey:'https://a.test'}),b=cookie('saved-B',{partitionKey:'https://b.test'});
  await saveSessionState({storageState:async()=>({cookies:[a,b,cookie('expired',{name:'old',expires:1})]}),pages:()=>[]},file);
  const f=restoreContext([cookie('newer-A',{partitionKey:'https://a.test'})]);await restoreSessionState(f.context,file);
  assert.deepEqual(f.imported,[b]);
});
test('same-origin tabs retain separate tokens and a cross-origin iframe retains its own storage',async t=>{
  const file=await sessionFile(t);
  await saveSessionState({storageState:async()=>({cookies:[]}),pages:()=>[
    tab('https://app.test',{token:'A'},[frame('https://idp.test',{nonce:'idp-A'})]),
    tab('https://app.test',{token:'B'},[frame('https://idp.test',{nonce:'idp-B'})]),
  ]},file);
  const f=restoreContext();await restoreSessionState(f.context,file);assert.equal(f.pages.length,2);
  assert.equal(f.navigate(f.pages[0],'https://app.test').get('token'),'A');
  assert.equal(f.navigate(f.pages[1],'https://app.test').get('token'),'B');
  assert.equal(f.navigate(f.pages[0],'https://idp.test').get('nonce'),'idp-A');
  assert.equal(f.navigate(f.pages[1],'https://idp.test').get('nonce'),'idp-B');
});
test('logout clearing all sessionStorage never reinstalls saved tokens on navigation',async t=>{
  const file=await sessionFile(t);
  await saveSessionState({storageState:async()=>({cookies:[]}),pages:()=>[tab('https://app.test',{token:'saved',other:'restored'})]},file);
  const f=restoreContext();await restoreSessionState(f.context,file);
  const values=new Map([['token','newer-page-value']]);
  f.navigate(f.pages[0],'https://unrelated.test',values);assert.equal(values.has('other'),false);
  f.navigate(f.pages[0],'https://app.test',values);assert.equal(values.get('token'),'newer-page-value');assert.equal(values.get('other'),'restored');
  values.clear();f.navigate(f.pages[0],'https://app.test',values);assert.equal(values.size,0);
});
test('legacy single-tab checkpoint remains loadable without replaying navigation',async t=>{
  const file=await sessionFile(t);await fs.writeFile(file,JSON.stringify({cookies:[],sessions:{'https://app.test':{token:'legacy'}}}));
  const f=restoreContext();await restoreSessionState(f.context,file);
  assert.equal(f.navigate(f.pages[0],'https://app.test').get('token'),'legacy');
});

test('iframe restore is bound to the original top-level origin',async t=>{
  const file=await sessionFile(t);
  await saveSessionState({storageState:async()=>({cookies:[]}),pages:()=>[
    tab('https://app.test',{},[frame('https://idp.test',{nonce:'private-idp-nonce'})]),
  ]},file);
  const f=restoreContext();await restoreSessionState(f.context,file);
  assert.equal(f.navigate(f.pages[0],'https://idp.test',new Map(),'https://unrelated.test').size,0);
  assert.equal(f.navigate(f.pages[0],'https://idp.test',new Map(),'https://app.test').get('nonce'),'private-idp-nonce');
});
