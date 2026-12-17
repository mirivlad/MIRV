import {chromium,firefox} from 'playwright';
import assert from 'node:assert/strict';
const name=process.env.MIRV_INVENTORY_ENGINE||'chromium';
const browser=await (name==='firefox'?firefox:chromium).launch(name==='firefox'?{headless:true}:{headless:true,executablePath:process.env.CHROME_BIN||'/usr/bin/google-chrome',args:['--disable-dev-shm-usage',...(process.env.CI?['--no-sandbox']:[])]});
const base=process.env.MIRV_TEST_BASE;
const password=process.env.MIRV_TEST_ADMIN_PASSWORD;
const errors=[];
const uuid=()=>crypto.randomUUID();
async function session(username){
 const context=await browser.newContext({locale:'ru-RU',viewport:{width:1440,height:900},colorScheme:'light'});
 await context.addInitScript(()=>{window.__compositionCSP=[];document.addEventListener('securitypolicyviolation',e=>window.__compositionCSP.push(e.violatedDirective))});
 const p=await context.newPage();p.on('pageerror',e=>errors.push(String(e)));await p.goto(base);await p.locator('#username').fill(username);await p.locator('#password').fill(password);await p.locator('form button').click();await p.locator('#logout').waitFor();return p;
}
async function request(p,path,body,status=200){const result=await p.evaluate(async ({path,body})=>{const r=await fetch('/api/v1'+path,body?{method:'POST',headers:{'Content-Type':'application/json','X-MIRV-CSRF':'1'},body:JSON.stringify(body)}:{});return {status:r.status,data:await r.json()}},{path,body});assert.equal(result.status,status,path+' '+JSON.stringify(result.data));return result.data}
try{
 const page=await session('rootadmin');
 const req=(path,body,status)=>request(page,path,body,status);
 const org=(await req('/organizations',{name:'UI composition '+name,request_key:uuid()})).id;
 await req('/organizations/'+org+'/members',{username:'acl-viewer',role:'viewer',expected:'none'});
 const create=async(kind,n)=>(await req('/inventory/write',{org_id:org,action:'create',version:0,request_key:uuid(),fields:{kind,name:n,allocation:kind==='component'?'warehouse':'service'}})).id;
 const a=await create('server','UI server A'),b=await create('server','UI server B'),disk=await create('component','UI disk'),ram=await create('component','UI RAM'),spare=await create('component','UI spare');
 await page.reload();await page.locator('#logout').waitFor();
 const detail=id=>req('/inventory/assets/'+id);
 const open=async(id,title)=>{await page.goto(base+'/#/inventory?asset='+id);await page.locator('.inv-detail h1').filter({hasText:title}).waitFor()};
 const move=async(id,title,host)=>{await open(id,title);await page.locator('#inv-move').click();await page.locator('#inv-life-target').selectOption(host);await page.locator('#inv-life-submit').click();await page.locator('dialog[open]').waitFor({state:'detached'});assert.equal((await detail(id)).parent_id,host)};
 await move(disk,'UI disk',a);
 await page.locator('.inv-composition button').filter({hasText:'UI server A'}).click();await page.locator('.inv-component-list button').filter({hasText:'UI disk'}).click();
 await page.locator('#inv-move').click();await page.locator('#inv-life-target').selectOption(b);await page.locator('#inv-life-submit').click();await page.locator('dialog[open]').waitFor({state:'detached'});
 assert.equal((await detail(disk)).parent_id,b);assert.equal((await detail(a)).component_count,0);
 await page.locator('#inv-history').click();await page.locator('.inv-revision').first().waitFor();await page.locator('.inv-revision summary').first().click();assert.match(await page.locator('.inv-revision').first().locator('.inv-event').innerText(),/UI server A/);assert.match(await page.locator('.inv-revision').first().locator('.inv-event').innerText(),/UI server B/);
 await page.locator('#inv-details').click();await page.locator('#inv-dispose').click();
 await page.locator('#inv-life-disposition').selectOption('sold');await page.locator('#inv-life-recipient').fill('Test buyer');await page.locator('#inv-life-price').fill('1000');await page.locator('#inv-life-currency').fill('RUB');assert.equal(await page.locator('#inv-life-document').count(),0);await page.locator('#inv-life-notes').fill('Synthetic sale note');
 await page.locator('#inv-life-submit').click();await page.locator('dialog[open]').waitFor({state:'detached'});assert.equal((await detail(disk)).disposition,'sold');assert.equal((await detail(disk)).parent_id,null);assert.equal(await page.locator('#inv-move').count(),0);
 await page.locator('#inv-history').click();await page.locator('.inv-revision').first().waitFor();await page.locator('.inv-revision summary').first().click();assert.match(await page.locator('.inv-revision').first().locator('.inv-event').innerText(),/Synthetic sale note/);assert.doesNotMatch(await page.locator('.inv-revision').first().locator('.inv-event').innerText(),/Документ \/ основание|Document \/ reference/);
 await move(ram,'UI RAM',b);await move(spare,'UI spare',b);
 await open(b,'UI server B');await page.locator('.inv-component-list li').first().waitFor();assert.equal(await page.locator('.inv-component-list li').count(),2);
 await page.locator('#inv-dispose').click();await page.locator('#inv-life-disposition').selectOption('sold');await page.locator('#inv-life-recipient').fill('Assembly buyer');await page.locator('#inv-life-child-'+ram).waitFor();assert.equal(await page.locator('#inv-life-submit').isDisabled(),true);
 await page.locator('#inv-life-child-'+ram).selectOption('include');await page.locator('#inv-life-child-'+spare).selectOption('warehouse');
 await page.setViewportSize({width:390,height:844});
 await page.locator('#inv-life-child-'+spare).scrollIntoViewIfNeeded();
 await page.screenshot({path:'.work/inventory-composition-'+name+'-sale.png'});
 const layout=await page.evaluate(()=>({inner:innerWidth,scroll:document.documentElement.scrollWidth,overflow:[...document.querySelectorAll('body *')].map(e=>({tag:e.tagName,cls:e.className?.baseVal||e.className,right:Math.round(e.getBoundingClientRect().right),w:e.scrollWidth,c:e.clientWidth})).filter(e=>e.right>innerWidth+2||e.w>e.c+5).slice(0,20)}));assert.equal(layout.scroll<=layout.inner,true,JSON.stringify(layout));
 await page.locator('#inv-life-submit').click();await page.locator('dialog[open]').waitFor({state:'detached'});
 assert.equal((await detail(b)).disposition,'sold');assert.equal((await detail(ram)).disposition,'sold');assert.equal((await detail(spare)).allocation,'warehouse');assert.equal((await detail(spare)).disposition,'retained');
 await page.locator('#locale').click();await page.locator('#theme').click();
 await page.locator('#inv-history').click();await page.locator('.inv-revision').first().waitFor();await page.locator('.inv-revision summary').first().click();assert.match(await page.locator('.inv-revision').first().locator('.inv-event').innerText(),/UI RAM/);assert.match(await page.locator('.inv-revision').first().locator('.inv-event').innerText(),/UI spare/);
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
 const viewer=await session('acl-viewer');await viewer.goto(base+'/#/inventory?asset='+spare);await viewer.locator('.inv-facts').waitFor();assert.equal(await viewer.locator('#inv-move,#inv-dispose,#inv-edit').count(),0);
 assert.deepEqual(errors,[]);assert.deepEqual(await page.evaluate(()=>window.__compositionCSP),[]);
 await page.setViewportSize({width:1440,height:900});await req('/organizations/'+org+'/change',{action:'archive'});const impact=await req('/runbooks/purge-impact?id='+org);await req('/organizations/'+org+'/purge',{mode:'delete',confirmation:org,snapshot:impact.snapshot});
 console.log('PASS '+name+' UI direct install/move without warehouse, individual disposal, assembly explicit decisions, history, mobile, localization and viewer ACL');
}finally{await browser.close()}
