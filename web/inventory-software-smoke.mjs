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
 const page=await session('rootadmin');const req=(path,body,status)=>request(page,path,body,status);
 const org=(await req('/organizations',{name:'UI software '+name,request_key:uuid()})).id;
 await page.reload();await page.locator('#logout').waitFor();
 await page.goto(base+'/#/inventory');await page.locator('#inv-create').click();
 await page.locator('#inv-edit-org').selectOption(org);
 await page.locator('#inv-name').fill('UI Office');
 await page.locator('#inv-kind').selectOption('software');
 await page.locator('#inv-software-version').fill('2024');
 await page.locator('#inv-license-type').fill('Subscription');
 await page.locator('#inv-license-seats').fill('10');
 await page.locator('#inv-license-until').fill('2000-01-01');
 await page.setViewportSize({width:390,height:844});
 await page.locator('#inv-license-until').scrollIntoViewIfNeeded();
 await page.screenshot({path:'.work/software-live-'+name+'.png'});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
 await page.locator('#inv-submit').click();await page.locator('dialog[open]').waitFor({state:'detached'});
 await page.locator('.inv-detail h1').filter({hasText:'UI Office'}).waitFor();
 assert.match(await page.locator('.inv-facts').innerText(),/Subscription/);
 await page.goto(base+'/#/overview');await page.locator('button.inv-asset-link').filter({hasText:'UI Office'}).click();
 await page.locator('.inv-detail h1').filter({hasText:'UI Office'}).waitFor();
 await page.locator('#locale').click();await page.locator('#theme').click();
 assert.deepEqual(errors,[]);assert.deepEqual(await page.evaluate(()=>window.__compositionCSP),[]);
 await req('/organizations/'+org+'/change',{action:'archive'});const impact=await req('/runbooks/purge-impact?id='+org);await req('/organizations/'+org+'/purge',{mode:'delete',confirmation:org,snapshot:impact.snapshot});
 console.log('PASS '+name+' software fields, expiry overview link, mobile, localization');
}finally{await browser.close()}
