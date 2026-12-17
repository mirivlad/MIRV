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
 const src=(await req('/organizations',{name:'UI transfer source '+name,request_key:uuid()})).id;
 const dst=(await req('/organizations',{name:'UI transfer destination '+name,request_key:uuid()})).id;
 const create=async(kind,n)=>(await req('/inventory/write',{org_id:src,action:'create',version:0,request_key:uuid(),fields:{kind,name:n,allocation:kind==='component'?'warehouse':'service'}})).id;
 const host=await create('server','Transfer server'),disk=await create('component','Transfer disk');
 await req('/inventory/lifecycle',{org_id:src,id:disk,version:1,request_key:uuid(),action:'move',fields:{target_id:host,target_version:1}});
 await page.reload();await page.locator('#logout').waitFor();
 const detail=id=>req('/inventory/assets/'+id);
 await page.goto(base+'/#/inventory?asset='+host);await page.locator('.inv-detail h1').filter({hasText:'Transfer server'}).waitFor();
 await page.locator('#inv-transfer').click();
 await page.locator('#inv-transfer-org').selectOption(dst);
 assert.equal(await page.locator('#inv-transfer-org option:checked').innerText(),'UI transfer destination '+name);
 await page.locator('#inv-transfer-notes').fill('Synthetic transfer');
 await page.setViewportSize({width:390,height:844});
 await page.screenshot({path:'.work/inventory-transfer-'+name+'.png'});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
 await page.locator('#inv-transfer-submit').click();
 await page.locator('dialog[open]').waitFor({state:'detached'});
 assert.equal((await detail(host)).org_id,dst);
 assert.equal((await detail(disk)).parent_id,host);
 assert.equal((await detail(disk)).org_id,dst);
 await page.locator('#inv-history').click();await page.locator('.inv-revision').first().waitFor();
 await page.locator('.inv-revision summary').first().click();
 assert.match(await page.locator('.inv-revision').first().locator('.inv-event').innerText(),/Synthetic transfer/);
 await page.locator('#locale').click();await page.locator('#theme').click();
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
 assert.deepEqual(errors,[]);assert.deepEqual(await page.evaluate(()=>window.__compositionCSP),[]);
 for(const org of [src,dst]){
  await req('/organizations/'+org+'/change',{action:'archive'});const impact=await req('/runbooks/purge-impact?id='+org);await req('/organizations/'+org+'/purge',{mode:'delete',confirmation:org,snapshot:impact.snapshot});
 }
 console.log('PASS '+name+' UI organization transfer, composition, history, mobile, localization');
}finally{await browser.close()}
