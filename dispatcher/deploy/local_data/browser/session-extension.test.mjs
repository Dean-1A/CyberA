import assert from 'node:assert/strict';
import {test} from 'node:test';
import {makeManagedBrowser} from './extension.mjs';
import {registerIdentitySessions} from './session-extension.mjs';
const env = {AGENT_DISPATCHER_BROWSER_ACCESS:'none', AGENT_DISPATCHER_RUN_ID:'proj_'+'a'.repeat(32)+'/g001/execute/i001',
  AGENT_DISPATCHER_ATTEMPT:'1', AGENT_DISPATCHER_WORKER_BASE_URL:'http://fixture.test/runtime',
  AGENT_DISPATCHER_WORKER_TOKEN:'dummy', AGENT_DISPATCHER_IDENTITY_SESSIONS:JSON.stringify({site:'http://site.test',accounts:['A']})};
test('HTTP-only execute exposes identity references without a project browser lease', async () => {
  const tools=[];
  await makeManagedBrowser({env})({registerTool: tool => tools.push(tool), on(){}});
  assert.deepEqual(tools.map(tool=>tool.name), ['browser_session']);
  assert.deepEqual(tools[0].parameters.properties.account.enum, ['anonymous','A']);
  for (const patched of [{AGENT_DISPATCHER_GRAPH_ONLY:'1'}, {AGENT_DISPATCHER_RUN_ID:env.AGENT_DISPATCHER_RUN_ID.replace('/execute/','/decide/')}]) {
    const hidden=[];
    await makeManagedBrowser({env:{...env,...patched}})({registerTool:tool=>hidden.push(tool),on(){}});
    assert.equal(hidden.length,0);
  }
});
test('identity requests carry attempt capability and stable non-replay receipt, never a guessed epoch', async () => {
  let tool; const requests=[];
  await registerIdentitySessions({registerTool: item=>{tool=item;}}, {env, fetchImpl:async (url, options)=>{
    requests.push({url, options});
    return new Response(JSON.stringify({ok:true,result:{sessions:[]}}), {headers:{'Content-Type':'application/json'}});
  }});
  await tool.execute('call-1',{action:'list'});
  await tool.execute('call-1',{action:'list'});
  const a=JSON.parse(requests[0].options.body), b=JSON.parse(requests[1].options.body);
  assert.deepEqual(a,b); assert.equal(a.operation,'identity'); assert.equal(a.attempt,1);
  assert.equal(Object.hasOwn(a,'epoch'),false);
  assert.equal(requests[0].options.headers.Authorization,'Bearer dummy');
  assert.equal(requests[0].options.redirect,'error');
});
test('identities reach the target only through gateway injection, one path', async () => {
  let tool; const sent=[];
  await registerIdentitySessions({registerTool: item=>{tool=item;}}, {env, fetchImpl:async (url, options)=>{
    sent.push(JSON.parse(options.body).arguments);
    return new Response(JSON.stringify({ok:true,result:{header:'X-CyberAgent-Identity',value:'cai_x'}}), {headers:{'Content-Type':'application/json'}});
  }});
  const {action, ...rest}=tool.parameters.properties;
  assert.deepEqual(action.enum, ['list','gateway_grant','open','live_open','call','close']);
  // No request-shaped parameters: the browser service never sends a request for the Agent.
  for (const name of ['url','method','headers','body']) assert.equal(Object.hasOwn(rest,name), false);
  assert.match(tool.description, /gateway_grant/);
  assert.doesNotMatch(tool.description, /\bhttp sends\b|Set-Cookie/);
  const result = await tool.execute('grant', {action:'gateway_grant', site:'http://site.test', account:'A', version:'v1'});
  assert.notEqual(result.isError, true);
  assert.deepEqual(sent, [{action:'gateway_grant', site:'http://site.test', account:'A', version:'v1'}]);
});
