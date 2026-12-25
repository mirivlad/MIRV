import {chromium,firefox} from 'playwright';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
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
const sample1=randomUUID(),sample2=randomUUID();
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
 const viewerAccount=await req('/accounts',{username:viewerName,display_name:'UI Viewer '+suffix,password,request_key:randomUUID()});
 await req('/organizations/'+orgA+'/members',{username:viewerName,role:'viewer',expected:'none'});
 await p.reload();await p.locator('#logout').waitFor();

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
 const upload=async sample=>{
  const snap=JSON.parse(JSON.stringify(fixture));
  snap.agent_id=agent1;snap.sample_id=sample;snap.collected_at='2026-12-19T09:30:00Z';
  snap.host.hostname=host1;snap.sections.system.hostname=host1;
  snap.sections.smbios.serial_number='UI-SERIAL-'+slug;
  snap.sections.system.password='TOPSECRET-UI-'+slug;
  return nodeAgent('/snapshots','POST',cred1,snap,201);
 };
 const up1=await upload(sample1),up2=await upload(sample2);
 assert.equal(up1.status,'accepted');assert.equal(up2.status,'accepted');

 // Install screen reuses the one-time key in generated commands and tabs.
 await p.locator('#agent-key-goto-install').click();
 await p.locator('main h1').filter({hasText:'Установка'}).waitFor();
 for(const tab of ['shell','deb','rpm','exe','msi','powershell']){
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

 // Agents list: local org filter defaults to all accessible orgs, search/status filters, no global selector.
 await nav(p,'nav-agents');
 await p.locator('main h1').filter({hasText:'Агенты'}).waitFor();
 await p.locator('#agent-f-status').waitFor();
 assert.equal(await p.locator('header select').count(),0,'no global organization selector');
 assert.equal(await p.locator('#agent-f-org').inputValue(),'');
 const firstOrgOption=await p.locator('#agent-f-org option').first().textContent();
 assert.ok(firstOrgOption?.includes('Все доступные организации'),'local org filter defaults to all');
 await p.locator('#agent-f-org').selectOption(orgA);
 await p.waitForFunction(()=>document.querySelectorAll('main tbody tr').length===2);
 await p.locator('main tbody tr').filter({hasText:host1}).waitFor();
 await p.locator('main tbody tr').filter({hasText:host2}).waitFor();
 assert.equal(await p.locator('main tbody tr').count(),2);
 await p.locator('#agent-f-q').fill(host1);
 await p.waitForFunction(h=>document.querySelectorAll('main tbody tr').length===1&&document.querySelector('main tbody').textContent.includes(h),host1);
 await p.locator('#agent-f-q').fill('');
 await p.locator('#agent-f-status').selectOption('never_seen');
 await p.waitForFunction(()=>document.querySelectorAll('main tbody tr').length===1);
 await p.locator('main tbody tr').filter({hasText:host2}).waitFor();
 assert.equal(await p.locator('main tbody tr').count(),1);
 await p.locator('#agent-f-status').selectOption('');
 await p.waitForFunction(()=>document.querySelectorAll('main tbody tr').length===2);
 await p.locator('main tbody tr').filter({hasText:host1}).waitFor();

 // Retention default 365 is displayed and configurable for organization owner/admin.
 const retention=p.locator('#retention-'+orgA);
 await retention.waitFor();
 assert.equal(await retention.inputValue(),'365');
 await retention.fill('30');
 await p.locator('#save-retention-'+orgA).click();
 await p.locator('.agent-retention .notice').filter({hasText:'Политика хранения сохранена'}).waitFor();
 assert.equal((await req('/agents/policies/'+orgA)).retention_days,30);

 // Agent card: one heading, one back control, manual actions, raw snapshots view/download, history.
 await p.locator('main tbody tr').filter({hasText:host1}).locator('button.agent-link').click();
 await p.locator('main h1').filter({hasText:host1}).waitFor();
 assert.equal(await p.locator('main h1').count(),1,'one page heading on agent card');
 assert.equal(await p.locator('main .agent-back').count(),1,'at most one back control');
 assert.equal(await p.locator('main .kb-crumb').count(),0,'no duplicate breadcrumbs');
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

 // History/versions/latest views stay loaded; status filters reflect active list.
 console.log('PASS '+engine+' agent keys/install, agents list/filter, retention, card actions and raw snapshot view/download');

 // Requests page: local filters, bulk launch, cancel selected/individual detail, events.
 await nav(p,'nav-agent-requests');
 await p.locator('main h1').filter({hasText:'Запросы агентам'}).waitFor();
 assert.equal(await p.locator('#agent-request-f-org').inputValue(),'');
 await p.locator('#agent-request-f-org').selectOption(orgA);
 await p.locator('main tbody tr').first().waitFor();
 await p.locator('#agent-request-bulk').click();
 await p.locator('dialog[open] #agent-bulk-org').selectOption(orgA);
 await p.locator('dialog[open] input[name=bulk-agent]').first().waitFor();
 const agentChecks=p.locator('dialog[open] input[name=bulk-agent]');
 assert.equal(await agentChecks.count(),2);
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
 await p.locator('#agent-import-preview').click();
 await p.locator('#agent-import-result').waitFor();
 assert.ok((await p.locator('#agent-import-result').innerText()).includes(off.sample_id));
 assert.ok((await p.locator('#agent-import-result').innerText()).includes('Валиден'));
 assert.equal(await p.locator('#agent-import-commit').isDisabled(),false);
 await p.locator('#agent-import-commit').click();
 await p.locator('#agent-import-notice').filter({hasText:'Импорт сохранён как обнаруженное устройство'}).waitFor();
 assert.equal(await p.locator('#agent-import-commit').isDisabled(),true);
 await p.locator('#agent-import-preview').click();
 await p.locator('#agent-import-result').filter({hasText:'Дубликат'}).waitFor();
 assert.equal(await p.locator('#agent-import-commit').isDisabled(),true);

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
  await viewer.waitForFunction(()=>document.querySelectorAll('main tbody tr').length===2);
  await viewer.locator('main tbody tr').filter({hasText:host1}).waitFor();
  await viewer.locator('main tbody tr').filter({hasText:host2}).waitFor();
  await viewer.locator('#agent-f-org').selectOption(orgA);
  const viewerPolicy=viewer.locator('.agent-policy-card[data-policy-org="'+orgA+'"]');
  await viewerPolicy.filter({hasText:'30'}).waitFor();
  assert.equal(await viewer.locator('#save-retention-'+orgA).count(),0,'viewer sees retention read-only');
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
