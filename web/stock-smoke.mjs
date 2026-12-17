import {chromium,firefox} from 'playwright';
import assert from 'node:assert/strict';
const name=process.env.MIRV_INVENTORY_ENGINE||'chromium';
const browser=await (name==='firefox'?firefox:chromium).launch(name==='firefox'?{headless:true}:{headless:true,executablePath:process.env.CHROME_BIN||'/usr/bin/google-chrome',args:['--disable-dev-shm-usage',...(process.env.CI?['--no-sandbox']:[])]});
const base=process.env.MIRV_TEST_BASE;
const password=process.env.MIRV_TEST_ADMIN_PASSWORD;
const errors=[];
const context=await browser.newContext({locale:'ru-RU',viewport:{width:1440,height:900},colorScheme:'light'});
const p=await context.newPage();p.on('pageerror',e=>errors.push(String(e)));
await p.addInitScript(()=>{window.__stockCSP=[];document.addEventListener('securitypolicyviolation',e=>window.__stockCSP.push(e.violatedDirective))});
async function req(path,body,status=200){const r=await p.evaluate(async ({path,body})=>{const r=await fetch('/api/v1'+path,body?{method:'POST',headers:{'Content-Type':'application/json','X-MIRV-CSRF':'1'},body:JSON.stringify(body)}:{});return {status:r.status,data:await r.json()}},{path,body});assert.equal(r.status,status,path+' '+JSON.stringify(r.data));return r.data}
const uuid=()=>crypto.randomUUID();
const closeDialog=()=>p.locator('dialog[open]').waitFor({state:'detached'});
const balance=async(n)=>{await p.waitForFunction(n=>Number(document.querySelector('.stock-balance')?.textContent?.replace(/[^\d.,]/g,'').replace(',','.'))===n,n)};
async function save(){await p.locator('#stock-submit').click();await closeDialog()}
async function operation(a,q,notes){await p.locator('#stock-op-'+a).click();await p.locator('#stock-quantity').fill(String(q));if(notes)await p.locator('#stock-notes').fill(notes)}
try{
 await p.goto(base);await p.locator('#username').fill('rootadmin');await p.locator('#password').fill(password);await p.locator('form button').click();await p.locator('#logout').waitFor();
 const org=(await req('/organizations',{name:'UI Stock '+name,request_key:uuid()})).id;
 const dest=(await req('/organizations',{name:'UI Stock destination '+name,request_key:uuid()})).id;await p.reload();await p.locator('#logout').waitFor();await p.locator('#nav-stock').click();await p.locator('#stock-materials-tab').click();await p.locator('#stock-create').waitFor();
 const boxes=await Promise.all(['#stock-org-filter','#stock-query','#stock-find'].map(x=>p.locator(x).boundingBox()));
 assert.ok(boxes.every(b=>Math.abs((b.y+b.height)-(boxes[0].y+boxes[0].height))<=2),JSON.stringify(boxes));
 await p.locator('#stock-create').click();await p.locator('#stock-org').selectOption(org);await p.locator('#stock-name').fill('RJ-45 UI '+name);await p.locator('#stock-minimum').fill('20');await save();await balance(0);
 await operation('receive',100);await p.locator('#stock-supplier').fill('Synthetic');await save();await balance(100);
 await operation('receive',50);await save();await balance(150);
 await operation('consume',166);await p.locator('#stock-submit').click();await p.locator('dialog[open] [role=alert]').waitFor();await p.locator('#stock-quantity').fill('134');await save();await balance(16);
 const actions=await p.locator('.stock-detail-actions button').evaluateAll(es=>es.map(e=>{const b=e.getBoundingClientRect();return {x:b.x,y:b.y,w:b.width,h:b.height}}));
 assert.equal(actions.length,9);assert.ok(actions.every(b=>Math.abs(b.w-actions[0].w)<2),JSON.stringify(actions));assert.ok(actions.every((b,i)=>Math.abs(b.x-actions[i%3].x)<2),JSON.stringify(actions));
 await p.screenshot({path:'.work/stock-live-'+name+'-desktop.png'});
 await p.locator('#stock-history').click();await p.locator('.stock-event').first().waitFor();assert.match(await p.locator('.stock-event').first().innerText(),/134/);
 await p.locator('#stock-op-return').click();await p.locator('#stock-return-event option').nth(1).waitFor({state:'attached'});await p.locator('#stock-return-event').selectOption({index:1});await p.locator('#stock-quantity').fill('2');await save();await balance(18);
 await p.locator('#stock-op-extract').click();assert.equal(await p.locator('#stock-quantity').getAttribute('readonly'),'');await p.locator('#stock-serial').fill('UI-SN');await save();await balance(17);
 await p.locator('#stock-lots').click();await p.locator('.stock-lot-row').first().waitFor();
 const detailUrl=p.url();
 await p.goto(base+'/#/overview');await p.locator('.stock-overview').waitFor();
 await p.locator('.stock-overview-row button').filter({hasText:'RJ-45 UI '+name}).click();await balance(17);
 assert.equal(p.url().includes('mode=materials'),true);
 await p.goto(detailUrl);await balance(17);
 await operation('move',1);await p.locator('#stock-dest-org').selectOption(dest);
 assert.equal(await p.locator('#stock-dest-item').count(),0);
 await save();await balance(16);
 const matching=await req('/inventory/stock?org='+dest);assert.equal(matching.length,1);assert.equal(Number(matching[0].quantity),1);
 await operation('move',1);await p.locator('#stock-dest-org').selectOption(dest);await save();await balance(15);
 assert.equal((await req('/inventory/stock?org='+dest)).length,1);
 await p.setViewportSize({width:390,height:844});await p.locator('#locale').click();await p.locator('#theme').click();
 assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await p.screenshot({path:'.work/stock-live-'+name+'-mobile.png'});
 await p.locator('#stock-op-receive').click();assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await p.screenshot({path:'.work/stock-live-'+name+'-dialog.png'});await p.keyboard.press('Escape');await closeDialog();
 assert.deepEqual(errors,[]);assert.deepEqual(await p.evaluate(()=>window.__stockCSP),[]);
 await req('/organizations/'+org+'/change',{action:'archive'});const impact=await req('/runbooks/purge-impact?id='+org);await req('/organizations/'+org+'/purge',{mode:'delete',confirmation:org,snapshot:impact.snapshot});
 await req('/organizations/'+dest+'/change',{action:'archive'});const destImpact=await req('/runbooks/purge-impact?id='+dest);await req('/organizations/'+dest+'/purge',{mode:'delete',confirmation:dest,snapshot:destImpact.snapshot});
 console.log('PASS '+name+' quantitative stock live UI: aligned filters, create, receive, insufficient-stock validation, FIFO consume, return, extraction, mobile EN dark, Escape and CSP');
}finally{await browser.close()}
