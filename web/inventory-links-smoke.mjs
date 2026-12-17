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
 const org=(await req('/organizations',{name:'UI links '+name,request_key:uuid()})).id;
 const host=(await req('/inventory/write',{org_id:org,action:'create',version:0,request_key:uuid(),fields:{kind:'server',name:'Link server'}})).id;
 const col=(await req('/runbooks/write',{org_id:org,action:'collection.create',title:'UI link collection',request_key:uuid()})).id;
 const doc=(await req('/runbooks/write',{collection_id:col,action:'document.create',title:'Operations doc',body:'Synthetic',request_key:uuid()})).id;
 await page.reload();await page.locator('#logout').waitFor();
 await page.goto(base+'/#/inventory?asset='+host);await page.locator('#inv-link-add').click();
 await page.locator('#inv-link-target option[value="'+doc+'"]').waitFor({state:'attached'});
 await page.locator('#inv-link-target').selectOption(doc);
 await page.setViewportSize({width:390,height:844});await page.screenshot({path:'.work/links-live-'+name+'.png'});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
 await page.locator('#inv-link-save').click();await page.locator('dialog[open]').waitFor({state:'detached'});
 await page.locator('button.inv-asset-link').filter({hasText:'Operations doc'}).click();
 await page.waitForURL('**document='+doc+'**');
 assert.deepEqual(errors,[]);assert.deepEqual(await page.evaluate(()=>window.__compositionCSP),[]);
 await req('/organizations/'+org+'/change',{action:'archive'});const impact=await req('/runbooks/purge-impact?id='+org);await req('/organizations/'+org+'/purge',{mode:'delete',confirmation:org,snapshot:impact.snapshot});
 // Independent metadata ACL: an organization viewer without a Vault grant
 // must not see the link, and opening it as the owner never reveals values.
 if((await req('/vault/status')).configured){
  const vaultOrg=(await req('/organizations',{name:'UI linked vault '+name,request_key:uuid()})).id;
  await req('/organizations/'+vaultOrg+'/members',{username:'acl-viewer',role:'viewer',expected:'none'});
  const sid=uuid();
  await req('/vault/write',{org_id:vaultOrg,id:sid,label:'Linked Vault record',revision:0,fields:[{name:'password',value:'synthetic-linked-value'}]});
  const vid=(await req('/inventory/write',{org_id:vaultOrg,action:'create',version:0,request_key:uuid(),fields:{kind:'server',name:'Vault linked asset'}})).id;
  await req('/inventory/link',{id:vid,version:1,target_id:sid,kind:'vault',action:'add',request_key:uuid()});
  await page.reload();await page.locator('#logout').waitFor();
  await page.goto(base+'/#/inventory?asset='+vid);
  await page.locator('button.inv-asset-link').filter({hasText:'Linked Vault record'}).click();
  await page.locator('dialog[open]').waitFor();
  assert.doesNotMatch(await page.locator('dialog[open]').innerText(),/synthetic-linked-value/);
  const viewer=await session('acl-viewer');await viewer.goto(base+'/#/inventory?asset='+vid);await viewer.locator('.inv-facts').waitFor();
  const viewerLinks=await request(viewer,'/inventory/assets/'+vid+'/links');
  assert.deepEqual(viewerLinks,[]);
  assert.equal(await viewer.getByText('Linked Vault record').count(),0);
 }
 console.log('PASS '+name+' typed links, navigation and mobile');
}finally{await browser.close()}
