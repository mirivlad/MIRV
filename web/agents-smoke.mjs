import {chromium,firefox} from 'playwright';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {resolve} from 'node:path';

const engine=process.env.MIRV_AGENT_ENGINE||'chromium';
const browser=engine==='firefox'?await firefox.launch({headless:true}):await chromium.launch({
 headless:true,executablePath:process.env.CHROME_BIN||'/usr/bin/google-chrome',
 args:['--disable-dev-shm-usage',...(process.env.CI?['--no-sandbox']:[])],
});
const base=process.env.MIRV_TEST_BASE;
const password=process.env.MIRV_TEST_ADMIN_PASSWORD;
assert.ok(base,'MIRV_TEST_BASE is required');
const errors=[];
const suffix=randomUUID().slice(0,8);
const slug=engine+'-'+suffix;
const sample1=randomUUID(),sample2=randomUUID(),sample3=randomUUID();
const host1='ui-agent-'+slug,host2='ui-agent2-'+slug;
const orgAName='UI Agent A '+slug,orgBName='UI Agent B '+slug;
const viewerName='ui-viewer-'+suffix;

async function newSession(username='rootadmin'){
 const context=await browser.newContext({locale:'ru-RU',viewport:{width:1440,height:900},colorScheme:'light'});
 await context.addInitScript(()=>{
  window.__agentCSP=[];
  document.addEventListener('securitypolicyviolation',e=>window.__agentCSP.push(e.violatedDirective));
  window.__copied='';
  Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{window.__copied=String(t)}}});
 });
 const p=await context.newPage();
 p.on('pageerror',e=>errors.push(String(e)));
 p.on('console',m=>{if(m.type()==='error'&&!m.text().includes('401 (Unauthorized)'))errors.push('console: '+m.text())});
 await p.goto(base);
 await p.locator('#username').fill(username);
 await p.locator('#password').fill(password);
 await p.locator('form button').click();
 await p.locator('#logout').waitFor();
 return {p,context};
}
async function request(p,path,body,status=200){
 const result=await p.evaluate(async ({path,body})=>{
  const r=await fetch('/api/v1'+path,body!==undefined?{method:'POST',headers:{'Content-Type':'application/json','X-MIRV-CSRF':'1'},body:JSON.stringify(body)}:{});
  return {status:r.status,data:await r.json().catch(()=>null)};
 },{path,body});
 assert.equal(result.status,status,path+' '+JSON.stringify(result.data));
 return result.data;
}
async function nodeAgent(path,method,token,body,expected=200){
 const res=await fetch(base+'/api/v1/mirv-agent'+path,{method,headers:{...(token?{Authorization:'Bearer '+token}:{}),...(body?{'Content-Type':'application/json'}:{})},body:body?JSON.stringify(body):undefined});
 const data=await res.json().catch(()=>null);
 assert.equal(res.status,expected,path+' '+JSON.stringify(data));
 return data;
}
function parseOrgId(href){const u=new URL(href);return new URLSearchParams(u.hash.split('?')[1]||'').get('id')}
async function nav(p,id){await p.locator('#'+id).click();}

try{
 const {p,context}=await newSession();
 const req=(path,body,status)=>request(p,path,body,status);
 // Create two isolated organizations for local filter and role checks.
 const orgA=(await req('/organizations',{name:orgAName,request_key:randomUUID()})).id;
 const orgB=(await req('/organizations',{name:orgBName,request_key:randomUUID()})).id;
 const orgC=(await req('/organizations',{name:'UI Agent C '+slug,request_key:randomUUID()})).id;
 const viewerAccount=await req('/accounts',{username:viewerName,display_name:'UI Viewer '+suffix,password,request_key:randomUUID()});
 await req('/organizations/'+orgA+'/members',{username:viewerName,role:'viewer',expected:'none'});
 await p.reload();await p.locator('#logout').waitFor();
 const fakeAgents=(count,start)=>Array.from({length:count},(_,i)=>{
  const n=start+i;return {id:randomUUID(),org_id:orgB,org_name:orgBName,hostname:'bulk-'+String(n).padStart(3,'0')+'-'+slug,
   os:'linux',arch:'amd64',agent_version:'1.0.0',status:'never_seen',archived_at:null,revoked_at:null};
 });
 const fakeGroups=(count,start)=>Array.from({length:count},(_,i)=>{
  const n=start+i;return {id:randomUUID(),org_id:orgB,name:'group-'+String(n).padStart(3,'0')+'-'+slug,description:'',
   version:1,archived_at:null,members:[]};
 });
 const agentPageRoute=async route=>{
  const u=new URL(route.request().url());
  if(u.pathname==='/api/v1/agents'&&u.searchParams.get('org_id')===orgB){
   const off=Number(u.searchParams.get('offset')||0);
   const list=off===0?fakeAgents(100,0):off===100?fakeAgents(1,100):[];
   await route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(list)});return;
  }
  await route.continue();
 };
 const groupPageRoute=async route=>{
  const u=new URL(route.request().url());
  if(u.pathname==='/api/v1/agents/groups'&&u.searchParams.get('org_id')===orgB){
   const off=Number(u.searchParams.get('offset')||0);
   const list=off===0?fakeGroups(100,0):off===100?fakeGroups(1,100):[];
   await route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(list)});return;
  }
  await route.continue();
 };

 // Registration keys: create through UI, capture one-time secret/commands.
 await nav(p,'nav-agent-keys');
 await p.locator('main h1').filter({hasText:'Ключи регистрации'}).waitFor();
 await p.locator('#agent-key-f-org').waitFor();
 assert.equal(await p.locator('#agent-key-f-org').inputValue(),'');
 await p.locator('#agent-key-create').click();
 await p.locator('dialog[open]').waitFor();
 assert.ok(await p.locator('dialog[open]').evaluate(d=>d.contains(document.activeElement)),'dialog focus stays inside');
 await p.locator('#agent-key-label').fill('UI key '+slug);
 await p.locator('#agent-key-scope').selectOption('org');
 await p.locator('#agent-key-org').selectOption(orgA);
 await p.locator('#agent-key-max').fill('5');
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-created-key').waitFor();
 const keySecret=(await p.locator('#agent-key-secret').innerText()).trim();
 assert.ok(keySecret.startsWith('mirvk_'),'registration key secret shown once');
 assert.ok((await p.locator('#agent-key-command').innerText()).includes(keySecret),'shell install command includes key');
 assert.ok(!(await p.locator('main table').innerText()).includes(keySecret),'secret is not in key metadata table');

 // Enroll two agents and upload raw snapshots with sensitive data to verify redaction/viewer independence.
 const enroll=async host=>nodeAgent('/enroll','POST',null,{schema_version:1,registration_key:keySecret,
  binding:{org_id:orgA},hostname:host,os:'linux',arch:'amd64',agent_version:'1.0.0',
  capabilities:['snapshot_v1','self_update_v1'],nonce:randomUUID().replace(/-/g,'')},201);
 const e1=await enroll(host1),e2=await enroll(host2);
 const agent1=e1.agent_id,agent2=e2.agent_id,cred1=e1.credential;
 const fixture=JSON.parse(readFileSync(resolve('tests/fixtures/mirv-agent/snapshot-linux-agent.json'),'utf8'));
 const upload=async (sample,serial)=>{
  const snap=JSON.parse(JSON.stringify(fixture));
  snap.agent_id=agent1;snap.sample_id=sample;snap.collected_at='2026-12-19T09:30:00Z';
  snap.host.hostname=host1;snap.sections.system.hostname=host1;
  snap.sections.smbios.serial_number=serial;
  snap.sections.system.password='TOPSECRET-UI-'+slug;
  return nodeAgent('/snapshots','POST',cred1,snap,201);
 };
 const up1=await upload(sample1,'UI-SERIAL-A-'+slug),up2=await upload(sample2,'UI-SERIAL-B-'+slug);
 const up3=await upload(sample3,'UI-SERIAL-B-'+slug);
 assert.equal(up1.status,'accepted');assert.equal(up1.changed,true);
 assert.equal(up2.status,'accepted');assert.equal(up2.changed,true);
 assert.equal(up3.status,'accepted');assert.equal(up3.changed,false,'unchanged snapshot not stored');

 // Install screen shows ready package download links and extra shell/PowerShell commands.
 await p.locator('#agent-key-goto-install').click();
 await p.locator('main h1').filter({hasText:'Установка'}).waitFor();
 await p.locator('#agent-install-extra').waitFor();
 assert.equal(await p.locator('main').getByText('manifest.json').count(),0);
 assert.equal(await p.locator('main').getByText('SHA-256').count(),0);
 assert.equal(await p.locator('#agent-install-extra').count(),1);
 const pendingDownloads=p.locator('#agent-install-pending [data-install-download]');
 const downloadCount=await pendingDownloads.count();
 if(downloadCount){
  assert.equal(downloadCount,7,'keyless package links for all platforms');
  assert.equal(await p.locator('#agent-install-auto button[data-install-download]').count(),7);
  for(const link of await pendingDownloads.all()){
   const href=await link.getAttribute('href');
   assert.ok(href&&href.includes('/api/v1/mirv-agent/install-packages/')&&!href.includes(keySecret)&&!href.includes('?'));
  }
  const dlPromise=p.waitForEvent('download');
  await p.locator('#agent-install-auto [data-install-download="linux-deb-amd64"]').click();
  const dl=await dlPromise;
  assert.ok(dl.suggestedFilename().includes('linux-deb-amd64-auto.deb'));
  assert.ok(!dl.suggestedFilename().includes(keySecret));
 } else {
  assert.ok((await p.locator('main').innerText()).includes('Пакеты ещё не опубликованы'));
 }
 for(const tab of ['shell','powershell']){
  await p.locator('#agent-install-tab-'+tab).click();
  assert.equal(await p.locator('#agent-install-tab-'+tab).getAttribute('aria-selected'),'true');
  const cmd=await p.locator('#agent-install-command').innerText();
  assert.ok(cmd.includes(keySecret),'install tab '+tab+' includes key');
 }
 await p.locator('#agent-install-tab-shell').click();
 await p.locator('#agent-install-copy').click();
 await p.waitForFunction(()=>window.__copied && window.__copied.length>0);
 assert.ok((await p.evaluate(()=>window.__copied)).includes(keySecret),'copy captured generated command');
 assert.ok((await p.locator('#agent-install-notice').innerText()).includes('Скопировано'));
 assert.equal(await p.locator('#agent-install-goto-keys').count(),0);

 // Back to keys: secret survives navigation, dismiss removes it, revoke key updates metadata.
 await nav(p,'nav-agent-keys');
 await p.locator('#agent-created-key').waitFor();
 assert.ok((await p.locator('#agent-key-secret').innerText()).trim()===keySecret);
 await p.locator('#agent-key-dismiss').click();
 assert.equal(await p.locator('#agent-created-key').count(),0);
 await p.locator('#agent-key-f-org').selectOption(orgA);
 const keyRow=p.locator('main tbody tr').filter({hasText:'UI key '+slug});
 await keyRow.waitFor();
 await keyRow.locator('[data-revoke-key]').click();
 await p.locator('dialog[open]').waitFor();
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-key-notice').filter({hasText:'Ключ отозван'}).waitFor();
 await keyRow.filter({hasText:'Отозван'}).waitFor();

 // Existing active key can be entered again after reload and used for auto packages.
 const installOrigin=process.env.MIRV_PUBLIC_ORIGIN||new URL(base).origin;
 const reusableKey=await req('/agents/registration-keys',{scope:'org',org_id:orgA,label:'UI existing '+slug,binding:{},request_key:randomUUID()});
 const reusableSecret=reusableKey.secret;
 let instanceSecret='';
 if(!downloadCount){
  const mockVariants=[['linux-deb-amd64','linux','amd64','deb'],['linux-deb-arm64','linux','arm64','deb'],['linux-rpm-amd64','linux','amd64','rpm'],['linux-rpm-arm64','linux','arm64','rpm'],['windows-exe','windows','amd64','exe'],['windows-msi-modern','windows','amd64','msi'],['windows-msi-legacy','windows','amd64','msi']];
  const mockOptions={server_url:installOrigin,version:'0.5.2',downloads:mockVariants.map(([id,os,arch,format])=>({id,os,arch,format,available:true,version:'0.5.2',href:'/api/v1/mirv-agent/install-packages/'+id}))};
  await p.route('**/api/v1/mirv-agent/install-options',route=>route.fulfill({status:200,contentType:'application/json',headers:{'Cache-Control':'no-store'},body:JSON.stringify(mockOptions)}));
  await p.route('**/api/v1/agents/install-packages',async route=>{
   const body=JSON.parse(route.request().postData()||'{}');
   const key=String(body.key||''),org=String(body.org_id||'');
   const fail=(status,code)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify({error:code})});
   if(key===reusableSecret){if(org&&org!==orgA)return fail(400,'invalid_input');return route.fulfill({status:200,headers:{'Content-Type':'application/octet-stream','Cache-Control':'no-store','Content-Disposition':'attachment; filename="mirv-agent-0.5.2-linux-deb-amd64-auto.deb"'},body:Buffer.from('mock package')});}
   else if(key===instanceSecret){if(!org)return fail(400,'organization_required');return route.fulfill({status:200,headers:{'Content-Type':'application/octet-stream','Cache-Control':'no-store','Content-Disposition':'attachment; filename="mirv-agent-0.5.2-linux-deb-amd64-auto.deb"'},body:Buffer.from('mock package')});}
   return fail(401,'invalid_registration_key');
  });
 }
 await nav(p,'nav-agent-install');
 await p.locator('main h1').filter({hasText:'Установка'}).waitFor();
 await p.locator('#agent-install-extra').waitFor();
 const existingInput=p.locator('#agent-install-existing-key');
 await existingInput.waitFor();
 assert.equal(await existingInput.getAttribute('type'),'password');
 assert.equal(await existingInput.inputValue(),'');
 await existingInput.fill(reusableSecret);
 await p.reload();
 await p.locator('main h1').filter({hasText:'Установка'}).waitFor();
 await p.locator('#agent-install-extra').waitFor();
 await p.locator('#agent-install-existing-key').waitFor();
 assert.equal(await p.locator('#agent-install-existing-key').inputValue(),'','key not retained after reload');
 assert.ok(!p.url().includes(reusableSecret),'key never placed in URL');
 const stored=await p.evaluate(()=>JSON.stringify(localStorage)+JSON.stringify(sessionStorage));
 assert.ok(!stored.includes(reusableSecret),'key not stored in browser storage');
 await p.locator('#agent-install-existing-key').fill(reusableSecret);
 let autoDlPromise=p.waitForEvent('download');
 await p.locator('#agent-install-auto [data-install-download="linux-deb-amd64"]').click();
 let autoDl=await autoDlPromise;
 assert.ok(autoDl.suggestedFilename().includes('linux-deb-amd64-auto.deb'));
 assert.ok(!autoDl.suggestedFilename().includes(reusableSecret));
 assert.ok(!(await p.locator('main').innerText()).includes(reusableSecret),'secret not rendered as text');
 // Organization mismatch uses the existing POST validation and stays an error.
 await p.locator('#agent-install-existing-org').selectOption(orgB);
 await p.locator('#agent-install-auto [data-install-download="linux-deb-amd64"]').click();
 await p.locator('#agent-install-download-error').filter({hasText:'Проверьте введённые данные'}).waitFor();
 await p.locator('#agent-install-existing-org').selectOption('');
 // Invalid, revoked and exhausted keys are rejected without leaking the secret.
 await p.locator('#agent-install-existing-key').fill('mirvk_'+'A'.repeat(43));
 await p.locator('#agent-install-auto [data-install-download="linux-deb-amd64"]').click();
 await p.locator('#agent-install-download-error').filter({hasText:'Ключ регистрации недействителен'}).waitFor();
 const revokedKey=await req('/agents/registration-keys',{scope:'org',org_id:orgA,label:'UI revoked install '+slug,binding:{},request_key:randomUUID()});
 await req('/agents/registration-keys/'+revokedKey.id+'/revoke',{request_key:randomUUID()});
 await p.locator('#agent-install-existing-key').fill(revokedKey.secret);
 await p.locator('#agent-install-auto [data-install-download="linux-deb-amd64"]').click();
 await p.locator('#agent-install-download-error').filter({hasText:'Ключ регистрации недействителен'}).waitFor();
 const exhaustedKey=await req('/agents/registration-keys',{scope:'org',org_id:orgC,label:'UI exhausted install '+slug,binding:{},max_uses:1,request_key:randomUUID()});
 await nodeAgent('/enroll','POST',null,{schema_version:1,registration_key:exhaustedKey.secret,binding:{org_id:orgC},hostname:'exhaust-'+slug,os:'linux',arch:'amd64',agent_version:'1.0.0',capabilities:['snapshot_v1','self_update_v1'],nonce:randomUUID().replaceAll('-','')},201);
 await p.locator('#agent-install-existing-key').fill(exhaustedKey.secret);
 await p.locator('#agent-install-auto [data-install-download="linux-deb-amd64"]').click();
 await p.locator('#agent-install-download-error').filter({hasText:'Ключ регистрации недействителен'}).waitFor();
 // Unbound instance key requires an explicit organization selection.
 const instanceKey=await req('/agents/registration-keys',{scope:'instance',label:'UI instance install '+slug,binding:{},request_key:randomUUID()});
 instanceSecret=instanceKey.secret;
 await p.locator('#agent-install-existing-key').fill(instanceKey.secret);
 await p.locator('#agent-install-existing-org').selectOption('');
 await p.locator('#agent-install-auto [data-install-download="linux-deb-amd64"]').click();
 await p.locator('#agent-install-download-error').filter({hasText:'Для ключа экземпляра выберите организацию'}).waitFor();
 await p.locator('#agent-install-existing-org').selectOption(orgB);
 autoDlPromise=p.waitForEvent('download');
 await p.locator('#agent-install-auto [data-install-download="linux-deb-amd64"]').click();
 autoDl=await autoDlPromise;
 assert.ok(autoDl.suggestedFilename().includes('linux-deb-amd64-auto.deb'));
 for(let i=errors.length-1;i>=0;i--)if(errors[i].includes('status of 400 (Bad Request)'))errors.splice(i,1);
 if(!downloadCount){await p.unroute('**/api/v1/mirv-agent/install-options');await p.unroute('**/api/v1/agents/install-packages');}

 // Keyless enrollments appear in the pending approval queue and are approved/rejected from UI.
 const origin=process.env.MIRV_PUBLIC_ORIGIN||new URL(base).origin;
 const signKeyless=(challenge,nonce,host,version,publicText,capabilities)=>{
  const fields=[origin,challenge,nonce,host,'linux','amd64',version,publicText];
  let message='mirv-agent-enroll-v2|';
  for(const value of fields)message+=Buffer.byteLength(value,'utf8')+':'+value+'|';
  message+=capabilities.length+'|';
  for(const capability of capabilities)message+=Buffer.byteLength(capability,'utf8')+':'+capability+'|';
  return Buffer.from(message,'utf8');
 };
 const makeKeyless=async host=>{
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const pub=publicKey.export({type:'spki',format:'der'}).subarray(-32);
  const publicText=pub.toString('base64url');
  const capabilities=['snapshot_v1','offline_collect','self_update_v1'];
  const challengeRes=await nodeAgent('/enroll/challenge','POST',null,{schema_version:1,identity:{algorithm:'ed25519',public_key:publicText}},200);
  const challenge=challengeRes.challenge;
  assert.ok(typeof challenge==='string'&&challenge.length>0,'server challenge issued');
  const nonce='nonce'+randomUUID().replaceAll('-','');
  const signatureText=sign(null,signKeyless(challenge,nonce,host,'1.0.0',publicText,capabilities),privateKey).toString('base64url');
  return {schema_version:1,binding:{org_id:null,department_id:null,location_id:null},hostname:host,os:'linux',arch:'amd64',agent_version:'1.0.0',
   capabilities,nonce,challenge,identity:{algorithm:'ed25519',public_key:publicText,signature:signatureText}};
 };
 const keylessHost='keyless-'+slug,rejectHost='reject-'+slug;
 await nodeAgent('/enroll','POST',null,await makeKeyless(keylessHost),202);
 await nodeAgent('/enroll','POST',null,await makeKeyless(rejectHost),202);
 const enrollments=await req('/agents/enrollments?offset=0');
 const keylessPending=enrollments.find(e=>e.hostname===keylessHost);
 const rejectPending=enrollments.find(e=>e.hostname===rejectHost);
 assert.ok(keylessPending&&rejectPending,'keyless pending registrations visible');
 // Agents list: local org filter defaults to all accessible orgs, search/status filters, no global selector.
 await nav(p,'nav-agents');
 await p.locator('main h1').filter({hasText:'Агенты'}).waitFor();
 await p.locator('#agent-f-status').waitFor();
 await p.locator('#agent-pending').waitFor();
 await p.locator(`[data-pending-id="${keylessPending.id}"] select`).selectOption(orgC);
 await p.locator(`[data-approve-enrollment="${keylessPending.id}"]`).click();
 await p.locator('#agent-pending .notice').filter({hasText:'Агент одобрен'}).waitFor();
 await p.locator(`[data-pending-id="${keylessPending.id}"]`).waitFor({state:'detached'});
 await p.locator(`[data-pending-id="${rejectPending.id}"] [data-reject-enrollment]`).click();
 await p.locator('dialog[open]').waitFor();
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-pending .notice').filter({hasText:'Регистрация отклонена'}).waitFor();
 await p.locator(`[data-pending-id="${rejectPending.id}"]`).waitFor({state:'detached'});
 // Pending queue pagination is independent from the registered agents list.
 await p.waitForFunction(()=>{const b=document.querySelector('#agent-pending-next');return !b||!b.disabled||document.querySelectorAll('#agent-pending tbody tr').length===0});
 if(await p.locator('#agent-pending-next').count()&&await p.locator('#agent-pending-next').isEnabled()){
  const page2=await req('/agents/enrollments?offset=100');
  const page2Paged=page2.filter(e=>e.hostname?.startsWith('paged-pending-'));
  assert.ok(page2Paged.length>0,'page 2 contains seeded pending rows');
  await p.locator('#agent-pending-next').click();
  const page2Ids=new Set(page2.map(e=>e.id));
  await p.waitForFunction(ids=>{
   const rows=Array.from(document.querySelectorAll('#agent-pending tbody tr'));
   return rows.length>0&&rows.length<=ids.length&&rows.every(r=>ids.includes(r.getAttribute('data-pending-id')));
  },[...page2Ids]);
  const pagedId=page2Paged[0].id;
  const pagedRow=p.locator(`#agent-pending tbody tr[data-pending-id="${pagedId}"]`);
  await pagedRow.locator('select').selectOption(orgC);
  await pagedRow.locator(`[data-approve-enrollment="${pagedId}"]`).click();
  await p.locator('#agent-pending .notice').filter({hasText:'Агент одобрен'}).waitFor();
  await p.waitForFunction(id=>!document.querySelector(`[data-pending-id="${id}"]`),pagedId);
  const rejectEntry=page2Paged.find(e=>e.id!==pagedId);
  if(rejectEntry){
   const rejectId=rejectEntry.id;
   const pagedReject=p.locator(`#agent-pending tbody tr[data-pending-id="${rejectId}"]`);
   await pagedReject.locator('[data-reject-enrollment]').click();
   await p.locator('dialog[open]').waitFor();
   await p.locator('dialog[open] button[type=submit]').click();
   await p.locator('#agent-pending .notice').filter({hasText:'Регистрация отклонена'}).waitFor();
   await p.waitForFunction(id=>!document.querySelector(`[data-pending-id="${id}"]`),rejectId);
  }
 }
 assert.equal(await p.locator('header select').count(),0,'no global organization selector');
 assert.equal(await p.locator('#agent-f-org').inputValue(),'');
 const firstOrgOption=await p.locator('#agent-f-org option').first().textContent();
 assert.ok(firstOrgOption?.includes('Все доступные организации'),'local org filter defaults to all');
 await p.locator('#agent-f-org').selectOption(orgA);
 await p.waitForFunction(()=>document.querySelectorAll('.agent-desktop-table tbody tr').length===2);
 await p.locator('.agent-desktop-table tbody tr').filter({hasText:host1}).waitFor();
 await p.locator('.agent-desktop-table tbody tr').filter({hasText:host2}).waitFor();
 assert.equal(await p.locator('.agent-desktop-table tbody tr').count(),2);
 await p.locator('#agent-f-q').fill(host1);
 await p.waitForFunction(h=>document.querySelectorAll('.agent-desktop-table tbody tr').length===1&&document.querySelector('.agent-desktop-table tbody').textContent.includes(h),host1);
 await p.locator('#agent-f-q').fill('');
 await p.locator('#agent-f-status').selectOption('never_seen');
 await p.waitForFunction(()=>document.querySelectorAll('.agent-desktop-table tbody tr').length===1);
 await p.locator('.agent-desktop-table tbody tr').filter({hasText:host2}).waitFor();
 assert.equal(await p.locator('.agent-desktop-table tbody tr').count(),1);
 await p.locator('#agent-f-status').selectOption('');
 await p.waitForFunction(()=>document.querySelectorAll('.agent-desktop-table tbody tr').length===2);
 await p.locator('.agent-desktop-table tbody tr').filter({hasText:host1}).waitFor();

 // Snapshot retention is intentionally absent; history is retained for the record lifetime.
 assert.equal(await p.locator('.agent-retention').count(),0,'snapshot retention UI removed');
 assert.equal((await p.locator('main').innerText()).includes('Хранение снимков'),false,'no retention label');

 // Agent card: one heading, one back control, manual actions, raw snapshots view/download, history.
 await p.locator('.agent-desktop-table tbody tr').filter({hasText:host1}).locator('button.agent-link').click();
 await p.locator('main h1').filter({hasText:host1}).waitFor();
 assert.equal(await p.locator('main h1').count(),1,'one page heading on agent card');
 assert.equal(await p.locator('main .agent-back').count(),1,'at most one back control');
 assert.equal(await p.locator('main .kb-crumb').count(),0,'no duplicate breadcrumbs');
 const cfgNow=await nodeAgent('/config?since=1','GET',cred1,undefined,200);
 const invReq=(cfgNow.requests||[]).find(r=>r.kind==='inventory');
 if(invReq){
  await nodeAgent('/requests/'+invReq.request_id+'/result','POST',cred1,{state:'failed',error_code:'collection_failed',error_message:'collection failed on device'},200);
 }
 await p.locator('#agent-inventory-status').waitFor();
 await p.locator('#agent-inventory-status button').first().click();
 await p.locator('#agent-inventory-status').filter({hasText:'Не удалось собрать данные'}).waitFor();
 assert.ok(!(await p.locator('#agent-inventory-status').innerText()).includes('collection_failed'),'readable error reason');
 await p.locator('#agent-snapshots').waitFor();
 await p.locator('#agent-snapshots tbody tr').first().waitFor();
 assert.equal(await p.locator('#agent-snapshots tbody tr').count(),2);
 await p.locator(`[data-snapshot-view="${sample1}"]`).click();
 await p.locator('#agent-snapshot-view').waitFor();
 assert.ok((await p.locator('#agent-snapshot-view').innerText()).includes(sample1));
 assert.ok((await p.locator('.agent-sections').innerText()).includes('system'));
 assert.ok(!(await p.locator('#agent-snapshot-view').innerText()).includes('TOPSECRET-UI-'+slug),'raw snapshot redacts forbidden keys');
 await p.locator('#agent-snapshot-tab-json').click();
 await p.locator('#agent-snapshot-json').waitFor();
 const jsonText=await p.locator('#agent-snapshot-json').innerText();
 assert.ok(jsonText.includes(sample1)&&jsonText.includes(host1));
 assert.ok(!jsonText.includes('TOPSECRET-UI-'+slug));
 const dlPromise=p.waitForEvent('download');
 await p.locator('#agent-snapshot-download').click();
 const dl=await dlPromise;
 assert.equal(dl.suggestedFilename(),'snapshot-'+sample1+'.json');
 const dlPath=await dl.path();
 const dlData=JSON.parse(readFileSync(dlPath,'utf8'));
 assert.equal(dlData.sample_id,sample1);
 assert.ok(!JSON.stringify(dlData).includes('TOPSECRET-UI-'+slug),'downloaded snapshot stays redacted');
 await p.locator('#agent-snapshot-close').click();
 await p.locator('#agent-run-inventory').click();
 await p.locator('#agent-notice').filter({hasText:'Запрос поставлен'}).waitFor();
 const retryCfg=await nodeAgent('/config?since=1','GET',cred1,undefined,200);
 const retryReq=(retryCfg.requests||[]).find(r=>r.kind==='inventory'&&r.reason==='manual');
 assert.ok(retryReq,'manual inventory request delivered after failure');
 await nodeAgent('/requests/'+retryReq.request_id+'/result','POST',cred1,{state:'succeeded',result:{sample_id:sample2,snapshot_status:'accepted'}},200);
 await p.locator('#agent-inventory-status .agent-section-head button').click();
 await p.locator('#agent-inventory-status [data-inventory-state="succeeded"]').waitFor();
 await p.locator('#agent-inventory-status [data-open-snapshot="'+sample2+'"]').waitFor();
 await p.locator('#agent-inventory-status [data-open-snapshot="'+sample2+'"]').click();
 await p.locator('#agent-snapshot-view').waitFor();
 assert.ok((await p.locator('#agent-snapshot-view').innerText()).includes(sample2),'request snapshot link opens the linked snapshot');
 await p.locator('#agent-snapshot-close').click();
 // A pending/failed request never borrows the previous result; latest success is separate.
 const previousDetail=await req('/agents/'+agent1);
 const previousRequestId=previousDetail.latest_inventory_request?.id||'';
 await p.locator('#agent-run-inventory').click();
 let pendingDetail=null;
 for(let i=0;i<20&&!pendingDetail;i++){
  const candidate=await req('/agents/'+agent1);
  const latest=candidate.latest_inventory_request;
  if(latest&&latest.id!==previousRequestId&&latest.state==='pending')pendingDetail=candidate;
  else await new Promise(r=>setTimeout(r,150));
 }
 assert.ok(pendingDetail,'second manual inventory request queued');
 const pendingReqId=pendingDetail.latest_inventory_request.id;
 await p.locator('#agent-inventory-status .agent-section-head button').click();
 await p.locator('#agent-inventory-status .agent-list-item[data-inventory-state="pending"]').waitFor();
 assert.equal(await p.locator('#agent-inventory-status .agent-list-item[data-inventory-state="pending"] [data-open-snapshot]').count(),0,'pending request has no borrowed snapshot');
 await p.locator('#agent-last-successful-inventory [data-open-successful-snapshot="'+sample2+'"]').waitFor();
 const pendingCfg=await nodeAgent('/config?since=1','GET',cred1,undefined,200);
 assert.ok((pendingCfg.requests||[]).some(r=>r.request_id===pendingReqId),'pending request delivered to agent');
 await nodeAgent('/requests/'+pendingReqId+'/result','POST',cred1,{state:'failed',error_code:'collection_failed',error_message:'collector failed again'},200);
 await p.locator('#agent-inventory-status .agent-section-head button').click();
 await p.locator('#agent-inventory-status .agent-list-item[data-inventory-state="failed"]').waitFor();
 assert.equal(await p.locator('#agent-inventory-status .agent-list-item[data-inventory-state="failed"] [data-open-snapshot]').count(),0,'failed request has no previous result');
 assert.ok((await p.locator('#agent-inventory-status').innerText()).includes('Не удалось собрать данные'));
 await p.locator('#agent-last-successful-inventory [data-open-successful-snapshot="'+sample2+'"]').click();
 await p.locator('#agent-snapshot-view').waitFor();
 assert.ok((await p.locator('#agent-snapshot-view').innerText()).includes(sample2),'last successful link opens its own snapshot');
 await p.locator('#agent-snapshot-close').click();
 await p.locator('#agent-run-diagnostics').click();
 await p.locator('#agent-notice').filter({hasText:'Запрос диагностики поставлен'}).waitFor();
 await p.locator('#agent-rotate').click();
 await p.locator('dialog[open]').waitFor();
 await p.keyboard.press('Escape');
 await p.locator('dialog[open]').waitFor({state:'detached'});
 assert.equal(await p.locator('#agent-rotated-secret').count(),0,'Escape closes confirmation without action');
 await p.locator('#agent-rotate').click();
 await p.locator('dialog[open]').waitFor();
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-rotated-secret').waitFor();
 assert.ok((await p.locator('#agent-rotated-secret').innerText()).startsWith('mirva_'),'rotated credential shown once');
 await p.locator('#agent-archive').click();
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-notice').filter({hasText:'Агент архивирован'}).waitFor();
 await p.locator('#agent-restore').click();
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-notice').filter({hasText:'Агент восстановлен'}).waitFor();
 await p.locator('#agent-history .agent-list-item').first().waitFor();
 const historyText=await p.locator('#agent-history').innerText();
 assert.ok(!/request\.result\.|agent\.enrolled|snapshot\.received/.test(historyText),'history uses readable localized labels');

 // History/versions/latest views stay loaded; status filters reflect active list.
 console.log('PASS '+engine+' agent keys/install, agents list/filter, history UI, card actions and raw snapshot view/download');

 // Requests page: local filters, bulk launch, cancel selected/individual detail, events.
 await nav(p,'nav-agent-requests');
 await p.locator('main h1').filter({hasText:'Запросы агентам'}).waitFor();
 assert.equal(await p.locator('#agent-request-f-org').inputValue(),'');
 await p.locator('#agent-request-f-org').selectOption(orgA);
 await p.locator('main tbody tr').first().waitFor();
 await p.route(/\/api\/v1\/agents\?/,agentPageRoute);
 await p.locator('#agent-request-bulk').click();
 await p.locator('dialog[open] #agent-bulk-org').waitFor();
 // Standard pagination reaches agents beyond the first 100 without losing selection across pages.
 await p.locator('dialog[open] #agent-bulk-org').selectOption(orgB);
 await p.waitForFunction(()=>document.querySelectorAll('dialog[open] input[name=bulk-agent]').length===100);
 assert.equal(await p.locator('#agent-bulk-next').isDisabled(),false);
 await p.locator('#agent-bulk-next').click();
 await p.waitForFunction(()=>document.querySelectorAll('dialog[open] input[name=bulk-agent]').length===1);
 await p.locator('dialog[open] input[name=bulk-agent]').first().check();
 await p.locator('dialog[open] .agent-checks legend').filter({hasText:'1 / 100'}).waitFor();
 await p.locator('#agent-bulk-prev').click();
 await p.waitForFunction(()=>document.querySelectorAll('dialog[open] input[name=bulk-agent]').length===100);
 await p.locator('dialog[open] #agent-bulk-org').selectOption(orgA);
 await p.waitForFunction(()=>document.querySelectorAll('dialog[open] input[name=bulk-agent]').length===2);
 await p.unroute(/\/api\/v1\/agents\?/,agentPageRoute);
 await p.locator('dialog[open] input[name=bulk-agent]').first().waitFor();
 const agentChecks=p.locator('dialog[open] input[name=bulk-agent]');
 assert.equal(await agentChecks.count(),2);
 assert.equal(await p.locator('#agent-bulk-prev').isDisabled(),true);
 assert.equal(await p.locator('#agent-bulk-next').count(),1);
 await agentChecks.nth(0).check();
 await agentChecks.nth(1).check();
 await p.locator('#agent-bulk-kind').selectOption('diagnostics');
 await p.locator('#agent-bulk-jitter').fill('5');
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-request-notice').filter({hasText:'Запросы созданы'}).waitFor();
 await p.locator('main tbody tr').filter({hasText:'Ожидает'}).first().waitFor();
 const pendingRow=p.locator('main tbody tr').filter({hasText:'Ожидает'}).first();
 await pendingRow.locator('[data-request-select]').check();
 await p.locator('#agent-request-cancel-selected').click();
 await p.locator('dialog[open]').waitFor();
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-request-notice').filter({hasText:'Запросы отменены'}).waitFor();
 const reqs=await req('/agents/requests?org_id='+orgA);
 assert.ok(reqs.some(r=>r.state==='canceled'),'canceled request persisted');
 await p.locator('main tbody tr').filter({hasText:'Отменена'}).first().waitFor();
 await p.locator('main tbody tr').filter({hasText:'Отменена'}).first().locator('[data-request-detail]').click();
 await p.locator('dialog[open] #agent-request-detail').filter({hasText:'История переходов'}).waitFor();
 await p.locator('dialog[open] button').filter({hasText:'Закрыть'}).click();
 await p.locator('dialog[open]').waitFor({state:'detached'});

 // Schedules: simple time rule, edit to CRON, delete to restore inheritance; effective preview.
 await nav(p,'nav-agent-schedules');
 await p.locator('main h1').filter({hasText:'Расписания'}).waitFor();
 await p.locator('#agent-schedule-f-org').selectOption(orgA);
 await p.locator('#agent-schedule-create').click();
 await p.locator('dialog[open]').waitFor();
 await p.locator('#agent-schedule-scope').selectOption('org');
 await p.locator('#agent-schedule-org').selectOption(orgA);
 await p.locator('#agent-schedule-kind').selectOption('time');
 await p.locator('#agent-schedule-time').fill('04:30');
 await p.locator('#agent-schedule-timezone').fill('UTC');
 await p.locator('#agent-schedule-jitter').fill('15');
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-schedule-notice').filter({hasText:'Расписание сохранено'}).waitFor();
 let schedRow=p.locator('main tbody tr').filter({hasText:orgAName});
 await schedRow.filter({hasText:'04:30'}).waitFor();
 await schedRow.locator('[data-schedule-edit]').click();
 await p.locator('dialog[open]').waitFor();
 await p.locator('#agent-schedule-kind').selectOption('cron');
 await p.locator('#agent-schedule-cron').fill('0 4 * * *');
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-schedule-notice').filter({hasText:'Расписание сохранено'}).waitFor();
 schedRow=p.locator('main tbody tr').filter({hasText:orgAName});
 await schedRow.filter({hasText:'0 4 * * *'}).waitFor();
 await schedRow.locator('[data-schedule-delete]').click();
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-schedule-notice').filter({hasText:'Расписание удалено'}).waitFor();
 await p.waitForFunction(name=>!Array.from(document.querySelectorAll('main tbody tr')).some(r=>r.textContent?.includes(name)),orgAName);
 // Global schedule validation still enforces common kind/timezone/jitter checks.
 await p.locator('#agent-schedule-create').click();
 await p.locator('dialog[open]').waitFor();
 await p.locator('#agent-schedule-scope').selectOption('global');
 await p.locator('#agent-schedule-kind').selectOption('cron');
 await p.locator('#agent-schedule-cron').fill('bad');
 await p.locator('#agent-schedule-timezone').fill('UTC');
 await p.locator('#agent-schedule-jitter').fill('0');
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('dialog[open] [role=alert]').filter({hasText:'CRON должен содержать 5 полей'}).waitFor();
 await p.locator('dialog[open] button[type=button]').filter({hasText:'Отмена'}).click();
 await p.locator('dialog[open]').waitFor({state:'detached'});
 // Bulk and schedule target selectors expose standard pagination controls.
 assert.equal(await p.locator('#agent-schedule-preview-prev').count(),1);
 assert.equal(await p.locator('#agent-schedule-preview-next').count(),1);
 // Schedule agent/group target pagination reaches rows beyond the first 100.
 await p.route(/\/api\/v1\/agents\?/,agentPageRoute);
 await p.locator('#agent-schedule-create').click();
 await p.locator('dialog[open]').waitFor();
 await p.locator('#agent-schedule-scope').selectOption('agent');
 await p.locator('#agent-schedule-org').selectOption(orgB);
 await p.waitForFunction(()=>document.querySelectorAll('#agent-schedule-target option').length===100&&!document.querySelector('#agent-schedule-target').disabled);
 await p.locator('#agent-schedule-target-next').click();
 await p.waitForFunction(()=>Array.from(document.querySelectorAll('#agent-schedule-target option')).some(o=>o.textContent.includes('bulk-100')));
 await p.unroute(/\/api\/v1\/agents\?/,agentPageRoute);
 await p.locator('dialog[open] button[type=button]').filter({hasText:'Отмена'}).click();
 await p.locator('dialog[open]').waitFor({state:'detached'});
 await p.route(/\/api\/v1\/agents\/groups\?/,groupPageRoute);
 await p.locator('#agent-schedule-create').click();
 await p.locator('dialog[open]').waitFor();
 await p.locator('#agent-schedule-scope').selectOption('group');
 await p.locator('#agent-schedule-org').selectOption(orgB);
 await p.waitForFunction(()=>document.querySelectorAll('#agent-schedule-target option').length===100&&!document.querySelector('#agent-schedule-target').disabled);
 await p.locator('#agent-schedule-target-next').click();
 await p.waitForFunction(()=>Array.from(document.querySelectorAll('#agent-schedule-target option')).some(o=>o.textContent.includes('group-100')));
 await p.unroute(/\/api\/v1\/agents\/groups\?/,groupPageRoute);
 await p.locator('dialog[open] button[type=button]').filter({hasText:'Отмена'}).click();
 await p.locator('dialog[open]').waitFor({state:'detached'});

 // Offline import: JSON validation, preview, commit and duplicate idempotency.
 await nav(p,'nav-agent-import');
 await p.locator('main h1').filter({hasText:'Импорт offline JSON'}).waitFor();
 await p.locator('#agent-import-org').selectOption(orgA);
 await p.locator('#agent-import-json').fill('{');
 await p.locator('#agent-import-preview').click();
 await p.locator('#agent-import-error').filter({hasText:'JSON не разобран'}).waitFor();
 const off=JSON.parse(readFileSync(resolve('tests/fixtures/mirv-agent/snapshot-offline-partial.json'),'utf8'));
 off.sample_id=randomUUID();off.host.hostname='offline-ui-'+slug;
 off.sections.system.hostname='offline-ui-'+slug;off.sections.smbios.serial_number='OFF-UI-'+slug;
 await p.locator('#agent-import-json').fill(JSON.stringify(off,null,2));
 // Preview/commit lock: organization, JSON, file and actions are blocked while a request is in flight.
 let releasePreview;
 const previewGate=new Promise(resolve=>{releasePreview=resolve});
 let holdPreview=true;
 await p.route(/\/api\/v1\/agents\/import\/preview$/,async route=>{
  if(holdPreview){holdPreview=false;await previewGate}
  await route.continue();
 });
 await p.locator('#agent-import-preview').click();
 await p.waitForFunction(()=>['agent-import-org','agent-import-json','agent-import-file','agent-import-sample','agent-import-preview','agent-import-clear'].every(id=>document.getElementById(id)?.disabled));
 releasePreview();
 await p.locator('#agent-import-result').waitFor();
 await p.unroute(/\/api\/v1\/agents\/import\/preview$/);
 assert.ok((await p.locator('#agent-import-result').innerText()).includes(off.sample_id));
 assert.ok((await p.locator('#agent-import-result').innerText()).includes('Валиден'));
 assert.equal(await p.locator('#agent-import-commit').isDisabled(),false);
 let releaseCommit;
 const commitGate=new Promise(resolve=>{releaseCommit=resolve});
 let holdCommit=true;
 await p.route(/\/api\/v1\/agents\/import$/,async route=>{
  if(holdCommit){holdCommit=false;await commitGate}
  await route.continue();
 });
 await p.locator('#agent-import-commit').click();
 await p.waitForFunction(()=>['agent-import-org','agent-import-json','agent-import-file','agent-import-sample','agent-import-preview','agent-import-clear','agent-import-commit'].every(id=>document.getElementById(id)?.disabled));
 releaseCommit();
 await p.locator('#agent-import-notice').filter({hasText:'Импорт сохранён как обнаруженное устройство'}).waitFor();
 await p.unroute(/\/api\/v1\/agents\/import$/);
 assert.equal(await p.locator('#agent-import-commit').isDisabled(),true);
 await p.locator('#agent-import-preview').click();
 await p.locator('#agent-import-result').filter({hasText:'Дубликат'}).waitFor();
 assert.equal(await p.locator('#agent-import-commit').isDisabled(),true);

 // Discovered devices: grouped systems, full-page card, manual decision and issues.
 await nav(p,'nav-agent-discovered');
 await p.locator('main h1').filter({hasText:'Обнаруженные устройства'}).waitFor();
 assert.equal(await p.locator('#agent-discovered-f-org').inputValue(),'');
 await p.locator('#agent-discovered-f-org').selectOption(orgA);
 await p.locator('#agent-discovered-table tbody tr').first().waitFor();
 await p.locator('#agent-discovered-f-match').selectOption('unmatched');
 await p.locator('#agent-discovered-f-q').fill(host1);
 const systemRow=p.locator('#agent-discovered-table tbody tr').filter({hasText:host1});
 await systemRow.waitFor();
 await systemRow.locator('[data-discovered-open]').click();
 await p.locator('#agent-detail-back').waitFor();
 await p.locator('main h1').filter({hasText:host1}).waitFor();
 await p.locator('#agent-accept-pc').waitFor();
 await p.locator('.agent-detail-technical summary').click();
 assert.ok((await p.locator('.agent-detail-technical').innerText()).includes('Идентификаторы'));
 await p.locator('#agent-detail-ignore').click();
 await p.locator('#agent-detail-notice').filter({hasText:'Изменения сохранены'}).waitFor();
 await p.locator('#agent-detail-back').click();
 await p.locator('#agent-view-systems').waitFor();
 // Policies moved to Settings with the same ACL.
 await nav(p,'nav-settings');
 await p.locator('#agent-policy-auto-'+orgA).waitFor();
 await p.locator('#agent-policy-auto-'+orgA).check();
 await p.locator('[data-policy-save="'+orgA+'"]').click();
 await p.locator('#agent-policy-notice').filter({hasText:'Политика сохранена'}).waitFor();
 assert.equal((await req('/agents/policies/'+orgA)).auto_create_unrecorded,true);
 await nav(p,'nav-agent-discovered');
 await p.locator('#agent-view-issues').click();
 const suggReject=p.locator('[data-suggestion-action="reject"]').first();
 if(await suggReject.count()){
  await suggReject.click();
  await p.locator('.notice').filter({hasText:'Предложение обновлено'}).waitFor();
 }
 assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'no horizontal overflow on discovered screen');
 assert.equal(await p.locator('main h1').count(),1,'one heading on discovered screen');
 assert.equal(await p.locator('main .kb-crumb').count(),0,'no duplicate breadcrumbs');

 // Second agent revoke action through the card.
 await nav(p,'nav-agents');
 await p.locator('#agent-f-org').selectOption(orgA);
 await p.locator('main tbody tr').filter({hasText:host2}).locator('button.agent-link').click();
 await p.locator('main h1').filter({hasText:host2}).waitFor();
 await p.locator('#agent-revoke').click();
 await p.locator('dialog[open] button[type=submit]').click();
 await p.locator('#agent-notice').filter({hasText:'Агент отозван'}).waitFor();
 await p.locator('.agent-card-meta').filter({hasText:'Отозван'}).waitFor();
 assert.equal(await p.locator('#agent-run-inventory').count(),0);

 // Reader role: no write controls, still sees allowed metadata and raw snapshots.
 const {p:viewer,context:viewerCtx}=await newSession(viewerName);
 try{
  await nav(viewer,'nav-agents');
  await viewer.locator('main h1').filter({hasText:'Агенты'}).waitFor();
  assert.equal(await viewer.locator('#agent-f-org').inputValue(),'');
  assert.equal(await viewer.locator('#agent-f-org option').count(),2,'viewer sees only accessible organization');
  await viewer.waitForFunction(()=>document.querySelectorAll('.agent-desktop-table tbody tr').length===2);
  await viewer.locator('.agent-desktop-table tbody tr').filter({hasText:host1}).waitFor();
  await viewer.locator('.agent-desktop-table tbody tr').filter({hasText:host2}).waitFor();
  await viewer.locator('#agent-f-org').selectOption(orgA);
  assert.equal(await viewer.locator('.agent-retention').count(),0);
  await nav(viewer,'nav-agent-keys');
  await viewer.locator('main h1').filter({hasText:'Ключи регистрации'}).waitFor();
  assert.equal(await viewer.locator('#agent-key-create').count(),0,'viewer cannot create keys');
  await viewer.locator('main tbody tr').first().waitFor();
  assert.equal(await viewer.locator('[data-revoke-key]').count(),0,'viewer cannot revoke keys');
  await nav(viewer,'nav-agent-requests');
  await viewer.locator('main h1').filter({hasText:'Запросы агентам'}).waitFor();
  assert.equal(await viewer.locator('#agent-request-bulk').count(),0,'viewer cannot bulk run');
  await viewer.locator('main tbody tr').first().waitFor();
  assert.equal(await viewer.locator('[data-request-select]:not(:disabled)').count(),0,'viewer cannot select requests');
  assert.equal(await viewer.locator('[data-request-cancel]').count(),0,'viewer cannot cancel requests');
  await nav(viewer,'nav-agent-schedules');
  await viewer.locator('main h1').filter({hasText:'Расписания'}).waitFor();
  assert.equal(await viewer.locator('#agent-schedule-create').count(),0,'viewer cannot create schedules');
  await viewer.locator('main tbody tr').first().waitFor();
  assert.equal(await viewer.locator('[data-schedule-edit],[data-schedule-delete]').count(),0,'viewer cannot edit schedules');
  await nav(viewer,'nav-agents');
  await viewer.locator('#agent-f-org').selectOption(orgA);
  await viewer.locator('main tbody tr').filter({hasText:host1}).locator('button.agent-link').click();
  await viewer.locator('main h1').filter({hasText:host1}).waitFor();
  assert.equal(await viewer.locator('#agent-run-inventory,#agent-run-config,#agent-run-diagnostics,#agent-rotate,#agent-revoke,#agent-archive').count(),0,'viewer has no agent actions');
  await viewer.locator(`[data-snapshot-view="${sample1}"]`).click();
  await viewer.locator('#agent-snapshot-view').waitFor();
  assert.ok((await viewer.locator('#agent-snapshot-view').innerText()).includes(sample1),'viewer can read authorized raw snapshot');
  await viewer.locator('#agent-snapshot-close').click();
  assert.deepEqual(await viewer.evaluate(()=>window.__agentCSP),[]);
 }finally{await viewerCtx.close()}

 // Mobile, dark, English: no overflow, mobile list, one heading/back control.
 await p.locator('#locale').click();
 await p.locator('#theme').click();
 await p.setViewportSize({width:390,height:844});
 await p.locator('#menu').click();
 await nav(p,'nav-agents');
 await p.locator('main h1').filter({hasText:'Agents'}).waitFor();
 await p.locator('#agent-f-org').selectOption(orgA);
 await p.locator('.agent-mobile-card').filter({hasText:host1}).waitFor();
 assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'no horizontal overflow on mobile agents list');
 assert.equal(await p.locator('#agent-f-org option').first().textContent(),'All accessible organizations');
 assert.equal(await p.locator('.agent-desktop-table').isVisible(),false);
 await p.locator('.agent-mobile-card').filter({hasText:host1}).locator('button.agent-link').click();
 await p.locator('main h1').filter({hasText:host1}).waitFor();
 assert.equal(await p.locator('main h1').count(),1);
 assert.equal(await p.locator('.agent-back').count(),1);
 assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'no horizontal overflow on mobile agent card');
 await p.locator('.agent-back').click();
 await p.locator('main h1').filter({hasText:'Agents'}).waitFor();
 assert.deepEqual(await p.evaluate(()=>window.__agentCSP),[]);

 // Clean up isolated fixture organizations.
 for(const [id,name] of [[orgA,orgAName],[orgB,orgBName]]){
  await req('/organizations/'+id+'/change',{action:'archive'});
  const impact=await req('/runbooks/purge-impact?id='+id);
  assert.ok(impact.agents>=0);
  await req('/organizations/'+id+'/purge',{mode:'delete',confirmation:id,snapshot:impact.snapshot});
 }
 assert.deepEqual(errors,[]);
 console.log('PASS '+engine+' requests, schedules, offline import, roles, mobile/dark/EN and cleanup');
}finally{
 await browser.close();
}
