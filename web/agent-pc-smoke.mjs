import {chromium,firefox} from 'playwright';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {existsSync,mkdirSync,mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {createHash} from 'node:crypto';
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
 page.on('console',m=>{if(m.type()==='error'&&!m.text().includes('401 (Unauthorized)')&&!m.text().includes('409 (Conflict)'))errors.push('console: '+m.text())});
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
 assert.ok((await page.locator('.agent-adopt').innerText()).includes('Сотрудник — запись справочника'),'employee vs asset hint visible');
 const inventoryNumber='INV-PC-'+suffix;
 const duplicateInventory='DUP-UI-'+suffix;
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
 // Server-side duplicate inventory error is shown in the form and nothing is adopted.
 await req('/inventory/write',{org_id:orgId,action:'create',version:0,request_key:crypto.randomUUID(),fields:{name:'Existing UI duplicate '+suffix,kind:'pc',inventory_number:duplicateInventory}});
 await page.locator('#agent-adopt-inventory').fill(duplicateInventory);
 await page.locator('#agent-adopt-submit').click();
 await page.locator('#agent-adopt-error').waitFor();
 assert.ok((await page.locator('#agent-adopt-error').innerText()).includes('Инвентарный номер уже используется в этой организации'),'localized duplicate inventory error');
 assert.ok(await page.locator('.agent-detail-page').isVisible(),'still on discovered PC card after failed adoption');
 assert.ok((await page.locator('#agent-adopt-inventory').inputValue())===duplicateInventory);
 const dupPcs=(await req('/inventory/assets?org='+orgId+'&offset=0')).filter(a=>a.inventory_number===duplicateInventory);
 assert.equal(dupPcs.length,1,'failed UI adoption created no duplicate card');
 await page.locator('#agent-adopt-inventory').fill(inventoryNumber);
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
 await page.waitForFunction(n=>document.querySelectorAll('.inv-component-list li').length===n,componentCount);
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

 // Synthetic real-PC fixture (offline import): readable config/peripherals, narrow
 // adoption form, and link-existing flow with peripheral creation in EN/dark.
 await page.setViewportSize({width:1440,height:900});
 const linkTarget=(await req('/inventory/write',{org_id:orgId,action:'create',version:0,request_key:crypto.randomUUID(),fields:{name:'Existing linked PC '+suffix,kind:'pc',manufacturer:'Gigabyte Technology Co., Ltd.',inventory_number:'LINK-'+suffix,accounting:'booked'}})).id;
 const fixtureSnap=JSON.parse(readFileSync('tests/fixtures/mirv-agent/snapshot-real-pc.json','utf8'));
 const fixtureHost='fixture-pc-'+suffix;
 fixtureSnap.source='offline';fixtureSnap.agent_id=null;fixtureSnap.sample_id=crypto.randomUUID();
 fixtureSnap.host.hostname=fixtureHost;fixtureSnap.sections.system.hostname=fixtureHost;
 await req('/agents/import',{org_id:orgId,snapshot:fixtureSnap,request_key:crypto.randomUUID()},201);
 if(await page.locator('#agent-detail-back').count()) await page.locator('#agent-detail-back').click();
 await page.locator('main h1').filter({hasText:'Discovered devices'}).waitFor();
 await page.locator('#agent-discovered-f-org').selectOption(orgId);
 await page.locator('#agent-discovered-f-q').fill(fixtureHost);
 const fixtureRow=page.locator('#agent-discovered-table tbody tr').filter({hasText:fixtureHost});
 await fixtureRow.waitFor();
 await fixtureRow.locator('[data-discovered-open]').click();
 await page.locator('.agent-detail-page').waitFor();
 await page.locator('main h1').filter({hasText:fixtureHost}).waitFor();
 const configText=await page.locator('.agent-configuration').innerText();
 for(const label of ['Motherboard','Processor','Memory','Storage','Graphics adapters','Physical network adapters']) assert.ok(configText.includes(label),'configuration includes '+label);
 assert.ok(configText.includes('Module details are unavailable'),'honest RAM module unavailability shown');
 assert.ok(configText.includes('Total memory'),'OS RAM total shown');
 const configItems=await page.locator('.agent-config-item').allInnerTexts();
 assert.ok(configItems.some(t=>t.includes('eth0')),'physical NIC shown in configuration');
 assert.ok(!configItems.some(t=>/veth|docker0|br-0f31a2/.test(t)),'virtual NICs not shown as material components');
 const periphText=await page.locator('.agent-peripherals-section').innerText();
 for(const label of ['24EA53','VE258','HP LaserJet P1005','Keyboard','Mouse','ITE Device']) assert.ok(periphText.includes(label),'peripheral shown: '+label);
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'no overflow on fixture PC detail');
 await page.locator('.agent-detail-technical summary').click();
 assert.ok((await page.locator('.agent-detail-technical').innerText()).includes('Technical identifiers and raw data'));

 // Accept form: preview components, optional peripheral selection and narrow layout.
 await page.locator('#agent-accept-pc').click();
 await page.locator('#agent-adopt-title').waitFor();
 assert.ok((await page.locator('#agent-adopt-title').innerText()).includes('Accept PC into accounting'));
 await page.waitForFunction(()=>document.querySelectorAll('[data-peripheral-preview]').length===6);
 await page.waitForFunction(()=>document.querySelectorAll('[data-component-preview]').length>0);
 assert.equal(await page.locator('[data-peripheral-include]').evaluateAll(boxes=>boxes.filter(b=>b.checked).length),3,'monitors and printer included by default');
 const keyboardRow=page.locator('[data-peripheral-preview][data-kind="keyboard"]');
 assert.equal(await keyboardRow.locator('[data-peripheral-include]').isChecked(),false);
 await keyboardRow.locator('[data-peripheral-include]').check();
 await keyboardRow.locator('[data-peripheral-inventory]').waitFor();
 await keyboardRow.locator('[data-peripheral-inventory]').fill('KB-UI-'+suffix);
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'no horizontal overflow on narrow adoption form');
 assert.equal(await page.locator('main h1').count(),1);
 await page.screenshot({path:join(screenshotDir,'05-narrow-adoption-form.png'),fullPage:true});
 await page.locator('#agent-adopt-cancel').click();
 await page.locator('#agent-adopt-title').waitFor({state:'detached'});
 await page.setViewportSize({width:1440,height:900});

 // Dark/EN link-existing flow creates standalone peripherals and preserves the card.
 await page.locator('#theme').click();
 await page.locator('#agent-link-existing').click();
 await page.locator('#agent-adopt-title').waitFor();
 assert.ok((await page.locator('#agent-adopt-title').innerText()).includes('Link to an existing card'),'link form English title: '+(await page.locator('#agent-adopt-title').innerText()));
 await page.waitForFunction(()=>document.querySelectorAll('[data-peripheral-preview]').length===6);
 await page.waitForFunction(sel=>document.querySelector(sel)?.options.length>1,'#agent-adopt-asset');
 await page.locator('#agent-adopt-asset').selectOption(linkTarget);
 await page.waitForFunction(name=>document.querySelector('#agent-adopt-preview-host')?.innerText.includes(name),'Existing linked PC '+suffix);
 await page.waitForFunction(()=>{const b=document.getElementById('agent-adopt-submit');return b&&!b.disabled});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'no overflow on dark link form');
 await page.locator('#agent-adopt-submit').click();
 await page.locator('.inv-facts').waitFor();
 assert.ok(page.url().includes('/inventory'),'link-existing navigated to asset card');
 assert.ok((await page.locator('main h1').innerText()).includes('Existing linked PC '+suffix));
 assert.ok((await page.locator('.inv-facts').innerText()).includes('LINK-'+suffix));
 const linkedCtx=await req('/inventory/assets/'+linkTarget+'/agent');
 assert.ok(linkedCtx.connected_peripherals.length>=3,'linked peripherals visible in asset context');
 const linkedPeriphNames=linkedCtx.connected_peripherals.map(p=>p.name);
 assert.ok(linkedPeriphNames.some(n=>n.includes('24EA53'))&&linkedPeriphNames.some(n=>n.includes('HP LaserJet P1005')));
 assert.equal(await page.locator('.inv-component-list li').count()>0,true,'linked PC received internal components');

 // 0.5.4 review regression through the real UI: two LG 24EA53 monitors with
 // distinct serials must create distinct standalone cards; the same serial
 // reuses its exact card. No weak model-name merge or duplicate is allowed.
 const fixtureBase=JSON.parse(readFileSync('tests/fixtures/mirv-agent/snapshot-real-pc.json','utf8'));
 function monitorSnapshot(host,serial){
  const snap=structuredClone(fixtureBase);
  snap.source='offline';snap.agent_id=null;snap.sample_id=crypto.randomUUID();
  snap.host.hostname=host;snap.sections.system.hostname=host;
  const mon=structuredClone(snap.sections.monitors.find(m=>m.model==='24EA53'));
  mon.serial_number=serial;
  mon.edid_hash='sha256:'+createHash('sha256').update(serial).digest('hex');
  snap.sections.monitors=[mon];snap.sections.peripherals=[];
  return snap;
 }
 function seriallessMonitorSnapshot(host,withEdid){
  const snap=structuredClone(fixtureBase);
  snap.source='offline';snap.agent_id=null;snap.sample_id=crypto.randomUUID();
  snap.host.hostname=host;snap.sections.system.hostname=host;
  const mon=structuredClone(snap.sections.monitors.find(m=>m.model==='24EA53'));
  mon.serial_number=null;
  if(withEdid)mon.edid_hash='sha256:'+createHash('sha256').update('same-serialless-edid').digest('hex');
  else delete mon.edid_hash;
  snap.sections.monitors=[mon];snap.sections.peripherals=[];
  return snap;
 }
 async function importSnapshot(snap){await req('/agents/import',{org_id:orgId,snapshot:snap,request_key:crypto.randomUUID()},201)}
 async function openDiscoveredSystem(host){
  await page.locator('#nav-agent-discovered').click();
  await page.locator('#agent-discovered-f-org').waitFor();
  await page.locator('#agent-discovered-f-org').selectOption(orgId);
  await page.locator('#agent-discovered-f-q').fill(host);
  const row=page.locator('#agent-discovered-table tbody tr').filter({hasText:host});
  await row.waitFor();
  await row.locator('[data-discovered-open]').click();
  await page.locator('.agent-detail-page').waitFor();
  await page.locator('main h1').filter({hasText:host}).waitFor();
 }
 async function acceptMonitorPC(host,serial,inv,expectReuse){
  await importSnapshot(monitorSnapshot(host,serial));
  await openDiscoveredSystem(host);
  await page.locator('#agent-accept-pc').click();
  await page.locator('#agent-adopt-title').waitFor();
  const monitorRow=page.locator('[data-peripheral-preview][data-kind="monitor"]');
  await monitorRow.waitFor();
  assert.equal(await monitorRow.locator('[data-peripheral-include]').isChecked(),true,'monitor selected by default');
  const text=await monitorRow.innerText();
  assert.ok(text.includes(serial),'monitor serial visible in adoption preview: '+text);
  if(expectReuse){
   assert.ok(text.includes('Existing card will be linked'),'same serial reuses existing card: '+text);
  }else{
   assert.ok(text.includes('A separate asset will be created'),'distinct serial creates a separate card: '+text);
   assert.ok(!text.includes('Existing card will be linked'),'distinct serial must not reuse another serial: '+text);
  }
  await page.locator('#agent-adopt-inventory').fill(inv);
  await page.locator('#agent-adopt-submit').click();
  await page.locator('.inv-facts').waitFor();
  await page.locator('#inv-open-discovered').waitFor();
  const rows=await req('/inventory/assets?org='+orgId+'&offset=0');
  return rows.find(a=>a.inventory_number===inv);
 }
 // Shared serial-less printer: UI shows possible card and explicit choices,
 // never auto-merges by model alone.
 const sharedHost='review-shared-printer-'+suffix;
 const sharedSnap=structuredClone(fixtureBase);
 sharedSnap.source='offline';sharedSnap.agent_id=null;sharedSnap.sample_id=crypto.randomUUID();
 sharedSnap.host.hostname=sharedHost;sharedSnap.sections.system.hostname=sharedHost;
 await importSnapshot(sharedSnap);
 await openDiscoveredSystem(sharedHost);
 await page.locator('#agent-accept-pc').click();
 await page.locator('#agent-adopt-title').waitFor();
 await page.waitForFunction(()=>document.querySelectorAll('[data-peripheral-preview]').length===6);
 const printerRow=page.locator('[data-peripheral-preview][data-kind="printer"]');
 assert.equal(await printerRow.getAttribute('data-action'),'ambiguous','printer by model requires explicit choice');
 assert.equal(await printerRow.locator('[data-peripheral-include]').isChecked(),false,'ambiguous printer not auto-selected');
 assert.ok((await printerRow.innerText()).includes('Possible cards'),'printer suggestion displayed');
 const assetsForPrinter=await req('/inventory/assets?org='+orgId+'&offset=0');
 const sharedPrinter=assetsForPrinter.find(a=>a.kind==='peripheral'&&a.name==='HP LaserJet P1005');
 assert.ok(sharedPrinter,'existing printer card present for explicit choice');
 await printerRow.locator('[data-peripheral-include]').check();
 const printerSelect=printerRow.locator('[data-peripheral-asset]');
 await printerSelect.waitFor();
 const printerOptions=await printerSelect.locator('option').evaluateAll(opts=>opts.map(o=>o.value));
 assert.ok(printerOptions.includes(sharedPrinter.id)&&printerOptions.includes('__new__'),'printer select offers existing and create-new choices: '+JSON.stringify(printerOptions));
 await printerSelect.selectOption(sharedPrinter.id);
 const sharedInv='SHARED-PRN-UI-'+suffix;
 await page.locator('#agent-adopt-inventory').fill(sharedInv);
 await page.locator('#agent-adopt-submit').click();
 await page.locator('.inv-facts').waitFor();
 await page.locator('#inv-open-discovered').waitFor();
 const assetsAfterShared=await req('/inventory/assets?org='+orgId+'&offset=0');
 assert.equal(assetsAfterShared.filter(a=>a.kind==='peripheral'&&a.name==='HP LaserJet P1005').length,1,'shared printer card reused without duplicate');
 const sharedPcAsset=assetsAfterShared.find(a=>a.inventory_number===sharedInv);
 const sharedPcCtx=await req('/inventory/assets/'+sharedPcAsset.id+'/agent');
 assert.ok(sharedPcCtx.connected_peripherals.some(p=>p.id===sharedPrinter.id),'shared printer linked to second PC');

 const monitorSerial1='REVIEW-DISTINCT-1',monitorSerial2='REVIEW-DISTINCT-2';
 const pcMon1=await acceptMonitorPC('review-mon-pc1-'+suffix,monitorSerial1,'MON-UI-1-'+suffix,false);
 let monitorCards=(await req('/inventory/assets?org='+orgId+'&offset=0')).filter(a=>a.kind==='peripheral'&&a.serial_number===monitorSerial1&&a.name.includes('24EA53'));
 assert.equal(monitorCards.length,1,'first serial created one standalone monitor card');
 const monitorCard1=monitorCards[0].id;
 const pcMon2=await acceptMonitorPC('review-mon-pc2-'+suffix,monitorSerial2,'MON-UI-2-'+suffix,false);
 let allAssets=await req('/inventory/assets?org='+orgId+'&offset=0');
 monitorCards=allAssets.filter(a=>a.kind==='peripheral'&&[monitorSerial1,monitorSerial2].includes(a.serial_number));
 assert.equal(monitorCards.length,2,'distinct monitor serials created two separate cards');
 const monitorCard2=allAssets.find(a=>a.kind==='peripheral'&&a.serial_number===monitorSerial2&&a.name.includes('24EA53')).id;
 assert.notEqual(monitorCard1,monitorCard2);
 const pcMon3=await acceptMonitorPC('review-mon-pc3-'+suffix,monitorSerial1,'MON-UI-3-'+suffix,true);
 allAssets=await req('/inventory/assets?org='+orgId+'&offset=0');
 assert.equal(allAssets.filter(a=>a.kind==='peripheral'&&[monitorSerial1,monitorSerial2].includes(a.serial_number)).length,2,'repeated serial did not duplicate a monitor card');
 const pcMon3Ctx=await req('/inventory/assets/'+pcMon3.id+'/agent');
 assert.ok(pcMon3Ctx.connected_peripherals.some(p=>p.id===monitorCard1),'same serial linked the existing monitor card');
 assert.ok(await page.locator('.inv-agent-context').innerText().then(t=>t.includes('24EA53')),'asset card shows connected monitor context');

 // Two identical monitors without serial: one with shared EDID, one without
 // any strong ID. Neither model nor EDID may merge them globally; a weak
 // suggestion requires explicit choice, including explicit create_new.
 async function acceptSeriallessMonitor(host,withEdid,inv,expectAction){
  await importSnapshot(seriallessMonitorSnapshot(host,withEdid));
  await openDiscoveredSystem(host);
  await page.locator('#agent-accept-pc').click();
  await page.locator('#agent-adopt-title').waitFor();
  const row=page.locator('[data-peripheral-preview][data-kind="monitor"]');
  await row.waitFor();
  assert.equal(await row.getAttribute('data-action'),expectAction,'serial-less monitor action for '+host);
  if(expectAction==='ambiguous'){
   assert.equal(await row.locator('[data-peripheral-include]').isChecked(),false,'weak monitor not auto-selected');
   assert.ok((await row.innerText()).includes('Possible cards'),'weak monitor suggestion shown');
   await row.locator('[data-peripheral-include]').check();
   const sel=row.locator('[data-peripheral-asset]');
   await sel.waitFor();
   const options=await sel.locator('option').evaluateAll(opts=>opts.map(o=>o.value));
   assert.ok(options.includes('__new__'),'weak monitor offers explicit create-new choice: '+JSON.stringify(options));
   await sel.selectOption('__new__');
   await row.locator('[data-peripheral-inventory]').waitFor();
   await row.locator('[data-peripheral-inventory]').fill(inv+'-P');
  }else{
   assert.equal(await row.locator('[data-peripheral-include]').isChecked(),true,'create action monitor selected by default');
   assert.ok((await row.innerText()).includes('A separate asset will be created'),'monitor create preview');
  }
  await page.locator('#agent-adopt-inventory').fill(inv);
  await page.locator('#agent-adopt-submit').click();
  await page.locator('.inv-facts').waitFor();
  await page.locator('#inv-open-discovered').waitFor();
  const rows=await req('/inventory/assets?org='+orgId+'&offset=0');
  return rows.find(a=>a.inventory_number===inv);
 }
 const seriallessBase=(await req('/inventory/assets?org='+orgId+'&offset=0')).filter(a=>a.kind==='peripheral'&&a.name.includes('24EA53')&&a.serial_number==='').length;
 await acceptSeriallessMonitor('review-nomon-edid1-'+suffix,true,'NOMON-UI-1-'+suffix,'create');
 await acceptSeriallessMonitor('review-nomon-edid2-'+suffix,true,'NOMON-UI-2-'+suffix,'create');
 let seriallessCards=(await req('/inventory/assets?org='+orgId+'&offset=0')).filter(a=>a.kind==='peripheral'&&a.name.includes('24EA53')&&a.serial_number==='');
 assert.equal(seriallessCards.length,seriallessBase+2,'two identical serial-less monitors with EDID created two cards');
 await acceptSeriallessMonitor('review-nomon-weak1-'+suffix,false,'NOMON-UI-3-'+suffix,'create');
 const weakCreated=await acceptSeriallessMonitor('review-nomon-weak2-'+suffix,false,'NOMON-UI-4-'+suffix,'ambiguous');
 seriallessCards=(await req('/inventory/assets?org='+orgId+'&offset=0')).filter(a=>a.kind==='peripheral'&&a.name.includes('24EA53')&&a.serial_number==='');
 assert.equal(seriallessCards.length,seriallessBase+4,'explicit create_new created a second weak serial-less monitor card');
 const weakCtx=await req('/inventory/assets/'+weakCreated.id+'/agent');
 assert.ok(weakCtx.connected_peripherals.some(p=>p.serial_number===''&&p.name.includes('24EA53')),'explicit create_new monitor linked to its PC');

 // Memory-only snapshot: RAM section stays visible with real modules even
 // without any other components, shows installed total vs OS MemTotal
 // separately, and never renders unknown total as zero.
 const memoryHost='memory-only-'+suffix;
 const memorySnap=structuredClone(fixtureBase);
 memorySnap.source='offline';memorySnap.agent_id=null;memorySnap.sample_id=crypto.randomUUID();
 memorySnap.host.hostname=memoryHost;
 memorySnap.sections={system:structuredClone(memorySnap.sections.system),memory:{total_bytes:null,modules:[
  {locator:'DIMM_A1',size_bytes:8*1024*1024*1024,type:'DDR5'},
  {locator:'DIMM_B1',size_bytes:8*1024*1024*1024,type:'DDR5'}]}};
 memorySnap.sections.system.hostname=memoryHost;
 await importSnapshot(memorySnap);
 await openDiscoveredSystem(memoryHost);
 const memorySection=page.locator('[data-memory-section]');
 await memorySection.waitFor();
 const memoryText=await memorySection.innerText();
 assert.ok(memoryText.includes('16 GB'),'installed total shown from real modules: '+memoryText);
 assert.ok(memoryText.includes('DIMM_A1')&&memoryText.includes('DIMM_B1'),'real slots shown without vendor/serial: '+memoryText);
 assert.ok(memoryText.includes('Unknown'),'unknown OS total shown as unknown, not zero: '+memoryText);
 assert.ok(memoryText.includes('OS available memory'),'OS MemTotal row shown separately: '+memoryText);
 assert.ok(!/(^|\D)0\s*(B|Б|GB|ГБ)/.test(memoryText),'unknown total must not render zero: '+memoryText);
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'no overflow on memory-only card');
 assert.deepEqual(await page.evaluate(()=>window.__agentCSP),[]);
 assert.deepEqual(errors,[]);
 console.log('PASS: real Linux agent install/registration, full PC discovery/adoption/asset card Playwright scenario, rescan, narrow/EN/dark, duplicate error, peripherals, link-existing, distinct-serial and serial-less monitor identity, and explicit shared-printer choice checks');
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
