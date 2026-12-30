import {chromium,firefox} from 'playwright';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {existsSync,mkdirSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';

const engine=process.env.MIRV_PC_ENGINE||'chromium';
const base=process.env.MIRV_TEST_BASE;
const password=process.env.MIRV_TEST_ADMIN_PASSWORD;
const origin=process.env.MIRV_PUBLIC_ORIGIN||new URL(base).origin;
const agentBinary=resolve(process.env.MIRV_AGENT_BINARY||'.work/agent-pc-e2e/mirv-agent');
const screenshotDir=resolve(process.env.MIRV_PC_SCREENSHOT_DIR||'.work/agent-pc-screenshots');
const containerImage=process.env.MIRV_AGENT_TEST_IMAGE||'golang:1.26.12-bookworm';
assert.ok(base,'MIRV_TEST_BASE is required');
assert.ok(password,'MIRV_TEST_ADMIN_PASSWORD is required');
assert.ok(existsSync(agentBinary),`agent binary missing: ${agentBinary}`);
mkdirSync(screenshotDir,{recursive:true});
const suffix=Math.random().toString(16).slice(2,10);
const hostName='mirv-'+suffix;
const container='mirv-380-agent-'+suffix;
const label=process.env.MIRV_AGENT_TEST_LABEL||'';
const orgName='PC flow '+suffix;
const temp=process.env.MIRV_PC_TEMP_DIR||mkdtempSync(join(tmpdir(),'mirv-pc-e2e-'));
const errors=[];
const launchOptions={headless:true,args:['--disable-dev-shm-usage',...(process.env.CI?['--no-sandbox']:[])]};
const chrome=process.env.CHROME_BIN||'/usr/bin/google-chrome';
if(existsSync(chrome))launchOptions.executablePath=chrome;
const browser=engine==='firefox'?await firefox.launch({headless:true}):await chromium.launch(launchOptions);
let page,orgId;

function docker(args,options={}){
 return execFileSync('docker',args,{encoding:'utf8',timeout:options.timeout||120000,stdio:['ignore','pipe','pipe']}).trim();
}
function dockerIgnore(args){try{docker(args)}catch{/* cleanup best effort */}}
async function req(path,body,status=200){
 const result=await page.evaluate(async ({path,body})=>{
  const r=await fetch('/api/v1'+path,body!==undefined?{method:'POST',headers:{'Content-Type':'application/json','X-MIRV-CSRF':'1'},body:JSON.stringify(body)}:{});
  return {status:r.status,data:await r.json().catch(()=>null)};
 },{path,body});
 assert.equal(result.status,status,path+' '+JSON.stringify(result.data));
 return result.data;
}
async function agentOnce(){
 const out=docker(['exec','-u','mirv-agent',container,'/opt/mirv-agent/mirv-agent','once','--config','/etc/mirv-agent/config.json','--require-delivery'],{timeout:120000});
 return out;
}
async function cleanup(){
 dockerIgnore(['rm','-f',container]);
 try{if(page&&!page.isClosed()&&orgId){
  await req('/organizations/'+orgId+'/change',{action:'archive'});
  const impact=await req('/runbooks/purge-impact?id='+orgId);
  await req('/organizations/'+orgId+'/purge',{mode:'delete',confirmation:orgId,snapshot:impact.snapshot});
 }}catch{/* isolated test database cleanup is best effort */}
 if(!process.env.MIRV_PC_TEMP_DIR)rmSync(temp,{recursive:true,force:true});
}
try{
 const context=await browser.newContext({locale:'ru-RU',viewport:{width:1440,height:900},colorScheme:'light'});
 await context.addInitScript(()=>{
  window.__agentCSP=[];
  document.addEventListener('securitypolicyviolation',e=>window.__agentCSP.push(e.violatedDirective));
 });
 page=await context.newPage();
 page.on('pageerror',e=>errors.push(String(e)));
 page.on('console',m=>{if(m.type()==='error'&&!m.text().includes('401 (Unauthorized)'))errors.push('console: '+m.text())});
 await page.goto(base);
 await page.locator('#username').fill('rootadmin');
 await page.locator('#password').fill(password);
 await page.locator('form button').click();
 await page.locator('#logout').waitFor();

 orgId=(await req('/organizations',{name:orgName,request_key:crypto.randomUUID()})).id;
 const employee=(await req('/directory/write',{org_id:orgId,kind:'staff',action:'create',request_key:crypto.randomUUID(),name:'Иван Петров '+suffix})).id;
 const responsible=(await req('/directory/write',{org_id:orgId,kind:'staff',action:'create',request_key:crypto.randomUUID(),name:'Пётр Сидоров '+suffix})).id;
 const department=(await req('/directory/write',{org_id:orgId,kind:'department',action:'create',request_key:crypto.randomUUID(),name:'ИТ-отдел '+suffix})).id;
 const location=(await req('/directory/write',{org_id:orgId,kind:'location',action:'create',request_key:crypto.randomUUID(),name:'Кабинет '+suffix})).id;
 const key=(await req('/agents/registration-keys',{scope:'org',org_id:orgId,label:'real agent '+suffix,binding:{},request_key:crypto.randomUUID()}));
 await page.reload();
 await page.locator('#logout').waitFor();

 // Real Linux agent: native install (account, directories, service templates,
 // configured enrollment) in an isolated container, then real collection and
 // delivery using the actual collector and server protocol.
 docker(['run','-d','--name',container,...(label?['--label',label]:[]),'--network','host','--hostname',hostName,'-v',agentBinary+':/tmp/mirv-agent:ro',containerImage,'sleep','infinity']);
 docker(['exec',container,'sh','-ec','install -d -m 0755 /opt/mirv-agent && install -m 0755 /tmp/mirv-agent /opt/mirv-agent/mirv-agent']);
 docker(['exec',container,'/tmp/mirv-agent','install','--url',origin,'--key',key.secret,'--org',orgId,'--no-start']);
 agentOnce();
 let agentRow=null;
 for(let i=0;i<20&&!agentRow;i++){
  const list=await req('/agents?org_id='+orgId+'&offset=0');
  agentRow=list.find(a=>a.hostname===hostName);
  if(!agentRow)await new Promise(r=>setTimeout(r,250));
 }
 assert.ok(agentRow,'real agent enrolled and visible');
 let agentDetail=await req('/agents/'+agentRow.id);
 if(agentDetail.latest_inventory_request?.state!=='succeeded'){
  // A second cycle reports the enroll request result if it was still pending.
  agentOnce();
  agentDetail=await req('/agents/'+agentRow.id);
 }
 assert.equal(agentDetail.latest_inventory_request?.state,'succeeded','real agent inventory request succeeded');
 const snapshotSample=agentDetail.latest_inventory_request.snapshot_sample_id;
 assert.ok(snapshotSample,'inventory request links its snapshot');
 const snapshots=await req('/agents/'+agentRow.id+'/snapshots?offset=0');
 assert.equal(snapshots.length,1,'one real collected snapshot');

 // UI: agent card, inventory result -> snapshot and discovered system.
 await page.locator('#nav-agents').click();
 await page.locator('main h1').filter({hasText:'Агенты'}).waitFor();
 await page.locator('#agent-f-org').selectOption(orgId);
 await page.locator('#agent-f-q').fill(hostName);
 await page.locator('main tbody tr').filter({hasText:hostName}).locator('button.agent-link').click();
 await page.locator('main h1').filter({hasText:hostName}).waitFor();
 await page.locator('#agent-inventory-status [data-inventory-state="succeeded"]').waitFor();
 await page.locator('#agent-inventory-status [data-open-snapshot="'+snapshotSample+'"]').click();
 await page.locator('#agent-snapshot-view').waitFor();
 assert.ok((await page.locator('#agent-snapshot-view').innerText()).includes(snapshotSample));
 await page.locator('#agent-snapshot-close').click();
 const discoveredButton=page.locator('#agent-current-inventory-links [data-open-discovered]').filter({hasText:hostName}).first();
 await discoveredButton.waitFor();
 await discoveredButton.click();

 // Discovered system card: one PC with components, readable configuration.
 await page.locator('.agent-detail-page').waitFor();
 await page.locator('main h1').filter({hasText:hostName}).waitFor();
 await page.locator('#agent-accept-pc').waitFor();
 assert.equal(await page.locator('main h1').count(),1,'one heading on discovered PC card');
 assert.ok(await page.locator('.agent-configuration').innerText(),'configuration section available');
 await page.waitForFunction(()=>document.querySelectorAll('.agent-config-item').length>0);
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'no horizontal overflow on PC card');
 await page.screenshot({path:join(screenshotDir,'01-before-accept.png'),fullPage:true});

 // One confirmation accepts the PC with inventory number and employee.
 await page.locator('#agent-accept-pc').click();
 await page.locator('#agent-adopt-name').waitFor();
 assert.equal(await page.locator('#agent-adopt-name').inputValue(),hostName);
 const inventoryNumber='INV-PC-'+suffix;
 await page.locator('#agent-adopt-inventory').fill(inventoryNumber);
 await page.waitForFunction(sel=>document.querySelector(sel)?.options.length>1,'#agent-adopt-user');
 await page.locator('#agent-adopt-user').selectOption(employee);
 await page.waitForFunction(sel=>document.querySelector(sel)?.options.length>1,'#agent-adopt-department');
 await page.locator('#agent-adopt-department').selectOption(department);
 await page.waitForFunction(sel=>document.querySelector(sel)?.options.length>1,'#agent-adopt-location');
 await page.locator('#agent-adopt-location').selectOption(location);
 await page.waitForFunction(sel=>document.querySelector(sel)?.options.length>1,'#agent-adopt-responsible');
 await page.locator('#agent-adopt-responsible').selectOption(responsible);
 await page.waitForFunction(()=>document.querySelectorAll('[data-component-preview]').length>0);
 assert.equal(await page.locator('#agent-adopt-submit').isEnabled(),true);
 await page.screenshot({path:join(screenshotDir,'02-accept-form.png'),fullPage:true});
 await page.locator('#agent-adopt-submit').click();

 // Direct transition to the PC asset card: composition, employee, agent context.
 await page.locator('#inv-open-discovered').waitFor();
 assert.ok(page.url().includes('/inventory'),'redirected to asset card: '+page.url());
 assert.ok((await page.locator('.inv-facts').innerText()).includes(inventoryNumber));
 assert.ok((await page.locator('.inv-facts').innerText()).includes('Иван Петров '+suffix));
 assert.ok((await page.locator('.inv-facts').innerText()).includes('Кабинет '+suffix));
 await page.waitForFunction(()=>document.querySelectorAll('.inv-component-list li').length>0);
 const componentCount=await page.locator('.inv-component-list li').count();
 assert.ok(componentCount>0,'internal components visible on asset card');
 const assetCtx=page.locator('.inv-agent-context');
 await assetCtx.waitFor();
 await page.waitForFunction(()=>document.querySelector('.inv-agent-context')?.innerText.includes('Обнаружение агентом'));
 const ctxText=await assetCtx.innerText();
 assert.ok(ctxText.includes(hostName),'agent hostname visible in asset card context');
 assert.ok(ctxText.includes('История снимков'),'snapshot history visible in asset card context');
 assert.ok(ctxText.includes(snapshotSample),'current snapshot visible in asset card context');
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'no horizontal overflow on asset card');
 await page.screenshot({path:join(screenshotDir,'03-after-accept.png'),fullPage:true});

 // Back to discovered system and forward to the card again.
 await page.locator('#inv-open-discovered').click();
 await page.locator('.agent-detail-page').waitFor();
 await page.locator('#agent-open-asset').waitFor();
 await page.locator('#agent-open-asset').click();
 await page.locator('.inv-facts').waitFor();
 await page.locator('#inv-open-discovered').waitFor();

 // Unchanged rescan from the real agent: no duplicate snapshots/cards/components.
 agentOnce();
 const snapshotsAfter=await req('/agents/'+agentRow.id+'/snapshots?offset=0');
 assert.equal(snapshotsAfter.length,1,'unchanged real rescan kept one snapshot');
 const assets=await req('/inventory/assets?org='+orgId+'&offset=0');
 const pcs=assets.filter(a=>a.kind==='pc'&&a.inventory_number===inventoryNumber);
 assert.equal(pcs.length,1,'unchanged rescan kept one PC card');
 const compsAfter=await req('/inventory/assets/'+pcs[0].id+'/components?offset=0');
 assert.equal(compsAfter.length,componentCount,'unchanged rescan kept the same component set');
 // Refresh the asset card and verify UI shows still one snapshot/component set.
 await page.reload();
 await page.locator('.inv-facts').waitFor();
 await page.locator('.inv-agent-context').waitFor();
 assert.equal(await page.locator('.inv-component-list li').count(),componentCount);
 assert.ok((await page.locator('.inv-agent-context').innerText()).includes(snapshotSample));

 // Narrow viewport and English: readable, no horizontal overflow.
 await page.setViewportSize({width:390,height:844});
 await page.locator('#locale').click();
 await page.locator('.inv-facts').waitFor();
 assert.equal(await page.locator('main h1').count(),1);
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'no horizontal overflow on narrow asset card');
 await page.screenshot({path:join(screenshotDir,'04-narrow-asset.png'),fullPage:true});
 await page.locator('#inv-open-discovered').click();
 await page.locator('.agent-detail-page').waitFor();
 await page.locator('#agent-open-asset').waitFor();
 assert.ok((await page.locator('#agent-open-asset').innerText()).includes('Open asset card'));
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'no horizontal overflow on narrow discovered card');
 assert.deepEqual(await page.evaluate(()=>window.__agentCSP),[]);
 assert.deepEqual(errors,[]);
 console.log('PASS: real Linux agent install/registration, full PC discovery/adoption/asset card Playwright scenario, rescan and narrow/EN checks');
 console.log('SCREENSHOTS: '+screenshotDir);
 await cleanup();
 orgId=null;
 await browser.close();
}catch(error){
 try{await cleanup()}catch{}
 await browser.close();
 console.error(error);
 process.exit(1);
}
