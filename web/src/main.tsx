import ExpiringSoftware from './ExpiringSoftware';
import StockWorkspace,{LowStock} from './Stock';
import Vault from './Vault';
import VaultSettings,{type VaultStatus} from './VaultSettings';
import Directory from './Directory';
import Integrations from './Integrations';
import Accounts from './Accounts';
import Runbooks from './Runbooks';
import {useState,useEffect,useRef} from 'react';
import type {FormEvent,ReactNode} from 'react';
import {createRoot} from 'react-dom/client';
import {ru,en} from './i18n';
import type {Key,Lang} from './i18n';
import './style.css';
import {useNavigation,pageRoute,type Page,type RunbookRoute,type DirectoryKind} from './navigation';
import {AgentsList,AgentCard} from './Agents';
import {AgentKeys} from './AgentKeys';
import {AgentInstall} from './AgentInstall';
import {AgentSchedules} from './AgentSchedules';
import {AgentRequests} from './AgentRequests';
import {AgentImport} from './AgentImport';
import {AgentDiscovered} from './AgentDiscovered';
import {AgentPolicies} from './AgentPolicies';
import type {CreatedKey} from './agentCommon';

type User={id:string;username:string;display_name:string;instance_admin:boolean};
type Org={id:string;name:string;role:'owner'|'admin'|'editor'|'viewer';created_at:string;archived_at:string|null};
type Build={version:string;commit:string;built_at:string;repository:string};
const repo='https://github.com/mirivlad/MIRV';
const icons:Record<string,ReactNode>={
 overview:<><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></>,
 directory:<><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 3v18M11 8h6m-6 4h6m-6 4h4"/></>,
 accounts:<><circle cx="12" cy="8" r="3"/><path d="M4 21v-2a8 8 0 0116 0v2"/></>,
 organizations:<><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M9 7h2m3 0h1M9 11h2m3 0h1M9 15h2m3 0h1M10 21v-3h4v3"/></>,
 inventory:<><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8m-4-4v4"/></>,
 stock:<><path d="M3 7l9-4 9 4v10l-9 4-9-4zM3 7l9 4 9-4M12 11v10"/></>,
 runbooks:<><path d="M5 3h11l4 4v14H5zM15 3v5h5M8 12h9m-9 4h9"/></>,
 vault:<><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 018 0v3M12 14v3"/></>,
 integrations:<><path d="M10 13l4-4M8 16l-1 1a4 4 0 01-6-6l4-4a4 4 0 016 0m2 10a4 4 0 006 0l4-4a4 4 0 00-6-6l-1 1"/></>,
 settings:<><circle cx="12" cy="12" r="3"/><path d="M12 2v4m0 12v4M2 12h4m12 0h4M5 5l3 3m8 8 3 3M19 5l-3 3m-8 8-3 3"/></>,
 search:<><circle cx="10" cy="10" r="6"/><path d="M15 15l5 5"/></>,
 plus:<path d="M12 5v14M5 12h14"/>,
 moon:<path d="M20 15a9 9 0 01-11-11A9 9 0 1020 15z"/>,
 sun:<><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l2 2m10 10 2 2M19 5l-2 2M7 17l-2 2"/></>,
 menu:<path d="M4 6h16M4 12h16M4 18h16"/>,
 logout:<><path d="M12 4H4v16h8M10 12h11m-4-4 4 4-4 4"/></>,
 github:<><path d="M9 19c-4 1-4-2-6-2m12 5v-4c0-1-.3-2-1-2 4-.5 6-2 6-6 0-1-.4-3-1.5-4 .2-1 .2-2-.5-3-2 0-3 1-4 1a14 14 0 00-6 0C7 4 6 3 4 3c-.7 1-.7 2-.5 3C2.4 7 2 9 2 10c0 4 2 5.5 6 6-.7.5-1 1-1 2v4"/></>,
 agent:<><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/></>,
 key:<><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9m-3 3 3 3m-6 0 2 2"/></>,
 download:<><path d="M12 3v12m-4-4 4 4 4-4M5 21h14"/></>,
 schedule:<><rect x="3" y="5" width="18" height="16" rx="2"/><path d="M8 3v4m8-4v4M3 10h18M8 14h8m-8 4h5"/></>,
 requests:<><path d="M4 6h16M4 12h16M4 18h10"/><path d="M17 16l3 2-3 2"/></>,
 upload:<><path d="M12 16V4m-4 4 4-4 4 4M5 20h14"/></>
};
function Icon({name}:{name:string}){return <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">{icons[name]}</svg>}
function Brand(){return <div className="brand"><img src="/mark.svg" alt="" width="38" height="38"/><div><strong>M.I.R.V.</strong><small>Built to remember.</small></div></div>}
function pref<T extends string>(key:string,options:readonly T[],fallback:T):T{try{const v=localStorage.getItem(key);return options.includes(v as T)?v as T:fallback}catch{return fallback}}
function remember(key:string,value:string){try{localStorage.setItem(key,value)}catch{/* storage unavailable */}}
class APIError extends Error{constructor(readonly status:number,code:string,readonly row?:string){super(code)}}
async function api<T>(path:string,body?:object):Promise<T>{
 const response=await fetch('/api/v1'+path,{credentials:'same-origin',cache:'no-store',...(body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-MIRV-CSRF':'1'},body:JSON.stringify(body)})});
 const data=await response.json().catch(()=>null);
 if(!response.ok)throw new APIError(response.status,data?.error||'unavailable',data?.row);
 return data as T;
}
function App(){
 const [lang,setLang]=useState<Lang>(()=>pref('mirv.lang',['ru','en'],'ru'));
 const [theme,setTheme]=useState<'light'|'dark'>(()=>pref('mirv.theme',['light','dark'],matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'));
 const t=(k:Key)=>(lang==='ru'?ru:en)[k];
 const [build,setBuild]=useState<Build|null>(null),[user,setUser]=useState<User|null>(null),[orgs,setOrgs]=useState<Org[]>([]);
 const [vaultStatus,setVaultStatus]=useState<VaultStatus|null>(null);
 const [agentKey,setAgentKey]=useState<CreatedKey|null>(null);
 const [status,setStatus]=useState<'loading'|'ready'|'error'>('loading');
 const runbooksDirty=useRef(false),inventoryDirty=useRef(false);
 const onRunbooksDirty=useRef((dirty:boolean)=>{runbooksDirty.current=dirty}).current;
 const onInventoryDirty=useRef((dirty:boolean)=>{inventoryDirty.current=dirty}).current;
 function canLeaveRunbooks(){return (!runbooksDirty.current&&!inventoryDirty.current)||window.confirm(lang==='ru'?'Есть несохранённые изменения. Продолжить без сохранения?':'Unsaved changes. Continue without saving?')}
 const {route,restoreKey,write,current}=useNavigation(canLeaveRunbooks);
 const page=route.page,rbScope=page==='runbooks'?route.scope:'all',vaultScope=page==='vault'?route.scope:'all';
 const directoryOrg=page==='directory'||page==='organizations'?route.scope:'all',archiveView=page==='organizations'&&route.archive;
 const [query,setQuery]=useState('');
 function setDirectoryOrg(scope:string){const r=current.current;if(r.page==='directory'||r.page==='organizations')write({...r,scope,archive:false})}
 function setVaultScope(scope:string){write(pageRoute('vault',scope))}
 function setRbScope(scope:string){write(pageRoute('runbooks',scope))}
 function setArchiveView(archive:boolean){const r=current.current;if(r.page==='organizations')write({...r,scope:archive?'all':r.scope,archive})}
 function runbookLocation(runbook:RunbookRoute,replace=false){const r=current.current;if(r.page==='runbooks')write({...r,runbook},replace)}
 function directoryView(kind:DirectoryKind,archive:boolean){const r=current.current;if(r.page==='directory')write({...r,kind,archive})}
 const [menu,setMenu]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
 const [username,setUsername]=useState(''),[password,setPassword]=useState(''),[orgName,setOrgName]=useState('');
 const [creating,setCreating]=useState(false);
 const [editing,setEditing]=useState<{org:Org;action:'rename'|'archive'|'restore'|'purge'}|null>(null);
 const editDialog=useRef<HTMLDialogElement>(null);
 const [impact,setImpact]=useState<{collections:number;documents:number;attachments:number;staff:number;departments:number;locations:number;assets:number;stock_items:number;stock_lots:number;snapshot:string}|null>(null);
 const [purgeMode,setPurgeMode]=useState<'detach'|'delete'|''>(''),[purgeConfirmed,setPurgeConfirmed]=useState(false);
 const requestKey=useRef<{name:string;key:string}|null>(null);
 const dialog=useRef<HTMLDialogElement>(null),searchRef=useRef<HTMLInputElement>(null);
 const errorText=(e:unknown)=>e instanceof APIError?e.message:'unavailable';
 const translated=(s:string)=>s in ru?t(s as Key):t('unavailable');
 useEffect(()=>{document.documentElement.lang=lang;remember('mirv.lang',lang)},[lang]);
 useEffect(()=>{document.documentElement.dataset.theme=theme;remember('mirv.theme',theme)},[theme]);
 useEffect(()=>{api<Build>('/build').then(setBuild).catch(()=>{});void refresh()},[]);
 useEffect(()=>{if(creating)dialog.current?.showModal();else dialog.current?.close()},[creating]);
 useEffect(()=>{if(editing)editDialog.current?.showModal();else editDialog.current?.close()},[editing]);
 useEffect(()=>{const fn=(e:KeyboardEvent)=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&user){e.preventDefault();if(!canLeaveRunbooks())return;write(pageRoute('organizations'));setQuery('');requestAnimationFrame(()=>searchRef.current?.focus())}if(e.key==='Escape')setMenu(false)};window.addEventListener('keydown',fn);return()=>window.removeEventListener('keydown',fn)},[user,lang]);
 async function refresh(){setStatus('loading');setError('');setAgentKey(null);try{const u=await api<User>('/auth/me');const items=await api<Org[]>('/organizations');setUser(u);setOrgs(items);setVaultStatus(null);api<VaultStatus>('/vault/status').then(setVaultStatus).catch(()=>setVaultStatus({configured:false,state:'unavailable',can_initialize:false}));const returning=new URLSearchParams(location.search).get('oauth_return');if(returning){try{const dest=new URL(returning,location.origin);if(dest.origin===location.origin&&dest.pathname==='/oauth/authorize'){location.assign(dest.pathname+dest.search);return}}catch{/* Ignore invalid return URLs. */}}setStatus('ready')}catch(e){if(e instanceof APIError&&e.status===401){setUser(null);setOrgs([]);setVaultStatus(null);setAgentKey(null);setStatus('ready')}else setStatus('error')}}
 function handleFailure(e:unknown){if(e instanceof APIError&&e.status===401&&user){setUser(null);setOrgs([]);setVaultStatus(null);setAgentKey(null);setCreating(false);setEditing(null);write(pageRoute('overview'),true)}setError(errorText(e))}
 async function login(e:FormEvent){e.preventDefault();setBusy(true);setError('');try{await api('/auth/login',{username:username.trim(),password});setPassword('');await refresh()}catch(e){handleFailure(e)}finally{setBusy(false)}}
 async function logout(){if(!canLeaveRunbooks())return;setBusy(true);setError('');try{await api('/auth/logout',{});setUser(null);setOrgs([]);setVaultStatus(null);setAgentKey(null);write(pageRoute('overview'),true);setNotice('')}catch(e){handleFailure(e)}finally{setBusy(false)}}
 async function createOrg(e:FormEvent){e.preventDefault();const name=orgName.trim();if(!name)return;setBusy(true);setError('');
  if(requestKey.current?.name!==name)requestKey.current={name,key:crypto.randomUUID()};
  try{const org=await api<Org>('/organizations',{name,request_key:requestKey.current.key});setOrgs(items=>[...items.filter(x=>x.id!==org.id),org].sort((a,b)=>a.name.localeCompare(b.name)));write(pageRoute('organizations'));setQuery('');setCreating(false);setOrgName('');requestKey.current=null;setNotice('orgCreated')}catch(e){handleFailure(e)}finally{setBusy(false)}}
 function openAsset(id:string,orgId:string='all'){const next=pageRoute('inventory',orgId||'all');next.inventory.asset=id;if(!canLeaveRunbooks())return;write(next);setMenu(false)}
 function openAgent(id:string){if(!canLeaveRunbooks())return;write(pageRoute('agent','all',id));setMenu(false)}
 function openDiscovered(id:string){if(!canLeaveRunbooks())return;write({...pageRoute('agent-discovered','all'),discoveredId:id});setMenu(false)}
 function navigate(p:Page,resetDirectory=false,scope?:string){
  const r=current.current;if(p!==r.page&&!canLeaveRunbooks())return;
  const org=scope??(!resetDirectory&&(p==='organizations'||p==='directory')&&(r.page==='organizations'||r.page==='directory')&&r.scope!=='unassigned'?r.scope:'all');
  if(p!==r.page||resetDirectory)write(pageRoute(p,org));
  setMenu(false);setError('');setNotice('');setQuery('');
 }
 useEffect(()=>{setMenu(false);setCreating(false);setEditing(null);setError('');setNotice('');setQuery('')},[restoreKey]);
 function openCreate(){setOrgName('');setError('');setCreating(true)}
 function openEdit(org:Org,action:'rename'|'archive'|'restore'|'purge'){setOrgName(org.name);setError('');setNotice('');setPurgeMode('');setPurgeConfirmed(false);setImpact(null);setEditing({org,action});if(action==='purge')api<{collections:number;documents:number;attachments:number;staff:number;departments:number;locations:number;assets:number;stock_items:number;stock_lots:number;snapshot:string}>('/runbooks/purge-impact?id='+org.id).then(setImpact).catch(handleFailure)}
 async function changeOrg(e:FormEvent){e.preventDefault();if(!editing||busy||(editing.action==='purge'&&(!purgeMode||!purgeConfirmed||!impact)))return;setBusy(true);setError('');
  try{if(editing.action==='purge'){await api('/organizations/'+editing.org.id+'/purge',{mode:purgeMode,confirmation:editing.org.id,snapshot:impact?.snapshot})}else await api('/organizations/'+editing.org.id+'/change',{action:editing.action,...(editing.action==='rename'?{name:orgName.trim()}:{})});const items=await api<Org[]>('/organizations');setOrgs(items);if(directoryOrg!=='all'&&directoryOrg!=='unassigned'&&!items.some(o=>o.id===directoryOrg&&!o.archived_at))write({...current.current,scope:'all'},true);setNotice(editing.action==='rename'?'orgRenamed':editing.action==='archive'?'orgArchived':editing.action==='purge'?'orgPurged':'orgRestored');setEditing(null);setQuery('')}catch(e){handleFailure(e)}finally{setBusy(false)}
 }
 function orgDate(o:Org){return new Date(o.created_at).toLocaleString(lang==='ru'?'ru-RU':'en-GB',{dateStyle:'short',timeStyle:'short'})}
 const controls=<div className="controls"><button type="button" className="icon-button" id="locale" aria-label={t('switchLanguage')} onClick={()=>setLang(lang==='ru'?'en':'ru')}>{lang==='ru'?'EN':'RU'}</button><button type="button" className="icon-button" id="theme" aria-label={t('switchTheme')} title={t('switchTheme')} onClick={()=>setTheme(theme==='dark'?'light':'dark')}><Icon name={theme==='dark'?'sun':'moon'}/></button></div>;
 const hash=build?.commit&&/^[a-f0-9]{7,64}$/.test(build.commit)?build.commit:null;
 const footer=<footer><div><b>M.I.R.V.</b> <span>·</span> <span>{build?.version||t('unknown')}</span> <span>·</span> {hash?<a href={repo+'/commit/'+hash} title={hash}>{hash.slice(0,7)}</a>:<span>{t('unknown')}</span>} {build?.built_at&&build.built_at!=='unknown'&&<span className="build-date">· {build.built_at}</span>}</div><a href={repo} className="github"><Icon name="github"/>GitHub</a></footer>;
 const alert=error&&<p className="error" role="alert">{translated(error)}</p>;
 if(status!=='ready'||!user)return <div className="auth-shell"><header><Brand/>{controls}</header><main className="auth-main"><section className="auth-card"><div className="eyebrow">M.I.R.V. · {build?.version||t('unknown')}</div><h1>{status==='loading'?t('loading'):status==='error'?t('unavailable'):t('login')}</h1>{status==='error'?<button className="primary" onClick={()=>void refresh()}>{t('retry')}</button>:status==='ready'&&<><p className="muted">{t('loginHint')}</p><form onSubmit={login}><label>{t('username')}<input id="username" name="username" autoComplete="username" required maxLength={128} value={username} onChange={e=>setUsername(e.target.value)}/></label><label>{t('password')}<input id="password" name="password" type="password" autoComplete="current-password" required maxLength={1024} value={password} onChange={e=>setPassword(e.target.value)}/></label>{alert}<button className="primary full" disabled={busy}>{busy?t('loading'):t('signIn')}</button></form><p className="setup">{t('firstSetup')} <a href={repo+'/blob/main/docs/deployment.md'}>{t('installation')}</a></p></>}</section></main>{footer}</div>;
 const active=orgs.filter(o=>!o.archived_at);
 const archived=orgs.filter(o=>!!o.archived_at);
 const selected=active.find(o=>o.id===directoryOrg);
 const listed=archiveView?archived:active;
 const visible=listed.filter(o=>(archiveView||directoryOrg==='all'||o.id===directoryOrg)&&o.name.toLocaleLowerCase().includes(query.toLocaleLowerCase()));
 const directoryActions=<div className="row-actions"><button id="edit-org" disabled={!selected||!['owner','admin'].includes(selected.role)} onClick={()=>selected&&openEdit(selected,'rename')}>{t('editOrg')}</button>{user.instance_admin&&<button className="primary" id="create-org" onClick={openCreate}><Icon name="plus"/>{t('newOrg')}</button>}</div>;
 return <div className="shell"><a href="#main" className="skip" onClick={e=>{e.preventDefault();document.getElementById("main")?.focus()}}>{t('skip')}</a>{menu&&<button className="backdrop" aria-label={t('close')} onClick={()=>setMenu(false)}/>}<aside className={menu?'open':''}><Brand/><nav aria-label={t('workspace')}><span className="nav-heading">{t('workspace')}</span><button aria-current={page==='overview'?'page':undefined} onClick={()=>navigate('overview')}><Icon name="overview"/>{t('overview')}</button><button aria-current={page==='organizations'||page==='directory'?'page':undefined} onClick={()=>navigate('organizations',true)}><Icon name="directory"/>{t('directory')}</button><span className="nav-heading">{t('modules')}</span><button aria-current={page==='runbooks'?'page':undefined} onClick={()=>navigate('runbooks')}><Icon name="runbooks"/>{t('runbooks')}</button>{vaultStatus?.configured&&<button aria-current={page==='vault'?'page':undefined} onClick={()=>navigate('vault')}><Icon name="vault"/>{t('vault')}</button>}<button id="nav-inventory" aria-current={page==='inventory'?'page':undefined} onClick={()=>navigate('inventory')}><Icon name="inventory"/>{t('inventory')}</button><button id="nav-stock" aria-current={page==='stock'?'page':undefined} onClick={()=>navigate('stock')}><Icon name="stock"/>{t('stock')}</button><span className="nav-heading">MIRV Agent</span><button id="nav-agents" aria-current={page==='agents'||page==='agent'?'page':undefined} onClick={()=>navigate('agents')}><Icon name="agent"/>{t('agents')}</button><button id="nav-agent-keys" aria-current={page==='agent-keys'?'page':undefined} onClick={()=>navigate('agent-keys')}><Icon name="key"/>{t('agentKeys')}</button><button id="nav-agent-install" aria-current={page==='agent-install'?'page':undefined} onClick={()=>navigate('agent-install')}><Icon name="download"/>{t('agentInstall')}</button><button id="nav-agent-schedules" aria-current={page==='agent-schedules'?'page':undefined} onClick={()=>navigate('agent-schedules')}><Icon name="schedule"/>{t('agentSchedules')}</button><button id="nav-agent-requests" aria-current={page==='agent-requests'?'page':undefined} onClick={()=>navigate('agent-requests')}><Icon name="requests"/>{t('agentRequests')}</button><button id="nav-agent-import" aria-current={page==='agent-import'?'page':undefined} onClick={()=>navigate('agent-import')}><Icon name="upload"/>{t('agentImport')}</button><button id="nav-agent-discovered" aria-current={page==='agent-discovered'?'page':undefined} onClick={()=>navigate('agent-discovered')}><Icon name="search"/>{t('agentDiscovered')}</button><span className="nav-heading">{t('system')}</span>{(user.instance_admin||active.some(o=>['owner','admin'].includes(o.role)))&&<button aria-current={page==='accounts'?'page':undefined} onClick={()=>navigate('accounts')}><Icon name="accounts"/>{t('accounts')}</button>}<button id="nav-settings" aria-current={page==='settings'?'page':undefined} onClick={()=>navigate('settings')}><Icon name="settings"/>{t('settings')}</button></nav></aside><div className="workspace"><header><button id="menu" className="icon-button mobile-menu" aria-label={t('openMenu')} aria-expanded={menu} onClick={()=>setMenu(!menu)}><Icon name="menu"/></button><div className="header-right">{controls}<div className="account"><div className="avatar">{user.display_name.slice(0,1).toUpperCase()}</div><span>{user.display_name}</span><button className="icon-button" id="logout" aria-label={t('signOut')} title={t('signOut')} disabled={busy} onClick={()=>void logout()}><Icon name="logout"/></button></div></div></header><main id="main" tabIndex={-1}>
 {(page==='overview'||page==='settings'||page==='accounts')&&<div className="page-heading"><h1>{t(page)}</h1></div>}
 {(page==='organizations'||page==='directory')&&<><div className="page-heading"><h1>{t('directory')}</h1></div><div className="directory-navigation"><button aria-pressed={page==='organizations'} onClick={()=>navigate('organizations')}>{t('organizations')}</button><button id="directory-records" aria-pressed={page==='directory'} onClick={()=>navigate('directory')}>{lang==='ru'?'Учётные карточки':'Inventory records'}</button></div></>}{!creating&&!editing&&alert}{notice&&<p role="status" className="notice">{t(notice as Key)}</p>}
 {page==='overview'&&<><section className="panel summary"><h2>{t('myOrgs')}</h2><div className="count">{active.length}</div><button className="secondary" onClick={()=>navigate('organizations',true)}>{t('directory')} →</button></section><LowStock api={api} orgs={active} lang={lang} onOpen={id=>{const next=pageRoute('stock');next.inventory={...next.inventory,materials:true,material:id,low:!id};write(next)}}/><ExpiringSoftware api={api} orgs={active} lang={lang} onOpen={id=>{const next=pageRoute('inventory');next.inventory={...next.inventory,asset:id};write(next)}}/></>}
 {page==='organizations'&&<section className="panel"><div className="table-tools directory-scope"><label className="local-org-filter"><span>{t('selectOrg')}</span><select id="directory-org" value={directoryOrg==='unassigned'?'all':directoryOrg} onChange={e=>{setDirectoryOrg(e.target.value);setQuery('')}}><option value="all">{t('allOrgs')}</option>{active.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}</select></label>{directoryActions}</div><div className="org-tabs" aria-label={t('organizations')}><button className="secondary" aria-pressed={!archiveView} onClick={()=>{setArchiveView(false);setQuery('')}}>{t('activeOrgs')} ({active.length})</button><button className="secondary" aria-pressed={archiveView} onClick={()=>{setArchiveView(true);setQuery('')}}>{t('archive')} ({archived.length})</button></div><div className="table-tools"><label className="search"><Icon name="search"/><input ref={searchRef} value={query} onChange={e=>setQuery(e.target.value)} placeholder={t('search')} aria-label={t('search')}/><kbd>Ctrl K</kbd></label><span className="muted">{visible.length} / {listed.length}</span></div>{visible.length?<div className="table-wrap"><table><thead><tr><th>{t('name')}</th><th>{t('role')}</th><th>{t('createdAt')}</th><th>{t('actions')}</th></tr></thead><tbody>{visible.map(o=><tr key={o.id}><td><span className="org-cell"><Icon name="organizations"/>{o.name}</span><small className="org-id" title={o.id}>ID: {o.id.slice(0,8)}</small></td><td>{t(o.role)}</td><td className="org-date">{orgDate(o)}</td><td><div className="row-actions">{archiveView?o.role==='owner'&&<><button className="secondary" data-action="restore" onClick={()=>openEdit(o,'restore')}>{t('restore')}</button><button className="danger secondary" data-action="purge" onClick={()=>openEdit(o,'purge')}>{t('purgeOrg')}</button></>:<><button className="secondary" data-action="directory" onClick={()=>navigate('directory',false,o.id)}>{t('directory')}</button>{['owner','admin'].includes(o.role)&&<button className="secondary" data-action="rename" onClick={()=>openEdit(o,'rename')}>{t('edit')}</button>}{o.role==='owner'&&<button className="danger secondary" data-action="archive" onClick={()=>openEdit(o,'archive')}>{t('deleteOrg')}</button>}</>}</div></td></tr>)}</tbody></table></div>:<div className="empty"><Icon name="organizations"/><h2>{listed.length?t('noMatches'):archiveView?t('emptyArchive'):t('noOrgs')}</h2><p className="muted">{listed.length||archiveView?'':user.instance_admin?t('noOrgsHint'):t('noOrgAccess')}</p>{!archiveView&&!active.length&&user.instance_admin&&<button className="primary" onClick={openCreate}>{t('newOrg')}</button>}</div>}</section>}
 {page==='directory'&&<Directory key={restoreKey+":"+directoryOrg} api={api} orgs={active} initialOrg={directoryOrg} initialKind={route.kind} initialArchive={route.archive} onViewChange={directoryView} onOrgChange={setDirectoryOrg} lang={lang} actions={directoryActions} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))}/>}
 {(page==='inventory'||page==='stock')&&<StockWorkspace key={page+':'+restoreKey} api={api} orgs={active} route={route} onRouteChange={(next,replace)=>write(next,replace)} lang={lang} onDirtyChange={onInventoryDirty} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))} onOpenDiscovered={openDiscovered} onOpenAgent={openAgent}/>}
 {page==='vault'&&<Vault key={restoreKey+":"+vaultScope} api={api} org={active.find(o=>o.id===vaultScope)} orgs={active} scope={vaultScope} onScopeChange={setVaultScope} lang={lang} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))}/>}
 {page==='runbooks'&&<Runbooks key={restoreKey+":"+rbScope} initialRoute={route.runbook} onRouteChange={runbookLocation} api={api} orgs={active} instanceAdmin={user.instance_admin} scope={rbScope} onScopeChange={setRbScope} lang={lang} onDirtyChange={onRunbooksDirty} onOpenVaultSettings={()=>navigate('settings')} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))}/>}
 {page==='agents'&&<AgentsList key={restoreKey} api={api} orgs={active} user={user} lang={lang} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))} onOpenAgent={openAgent}/>}
 {page==='agent'&&<AgentCard key={route.agentId+":"+restoreKey} api={api} orgs={active} lang={lang} agentId={route.agentId} onBack={()=>navigate('agents')} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))} onOpenAsset={id=>openAsset(id)} onOpenDiscovered={openDiscovered}/>}
 {page==='agent-keys'&&<AgentKeys key={restoreKey} api={api} orgs={active} user={user} lang={lang} createdKey={agentKey} onCreatedKey={setAgentKey} onDismissKey={()=>setAgentKey(null)} onNavigate={p=>write(pageRoute(p,'all'))} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))}/>}
 {page==='agent-install'&&<AgentInstall key={restoreKey} api={api} orgs={active} user={user} lang={lang} createdKey={agentKey} onNavigate={p=>write(pageRoute(p,'all'))}/>}
 {page==='agent-schedules'&&<AgentSchedules key={restoreKey} api={api} orgs={active} user={user} lang={lang} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))}/>}
 {page==='agent-requests'&&<AgentRequests key={restoreKey} api={api} orgs={active} lang={lang} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))}/>}
 {page==='agent-import'&&<AgentImport key={restoreKey} api={api} orgs={active} lang={lang} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))}/>}
 {page==='agent-discovered'&&<AgentDiscovered key={restoreKey+':'+route.discoveredId} api={api} orgs={active} lang={lang} initialId={route.discoveredId} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))} onOpenAsset={openAsset} onOpenAgent={openAgent} onClearInitial={()=>write(pageRoute('agent-discovered','all'))}/>}
 {page==='accounts'&&<Accounts key={restoreKey} api={api} orgs={active} instanceAdmin={user.instance_admin} userId={user.id} lang={lang} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))} onChanged={async()=>{setUser(await api<User>('/auth/me'));setOrgs(await api<Org[]>('/organizations'))}}/>}
 {page==='settings'&&<div className="settings-grid" key={restoreKey}><section className="panel padded"><h2>{t('account')}</h2><dl><dt>{t('username')}</dt><dd>{user.username}</dd><dt>{t('role')}</dt><dd>{t(user.instance_admin?'instanceAdmin':'member')}</dd></dl><p className="muted">{t('accountHint')}</p></section><section className="panel padded"><h2>{t('settings')}</h2><label>{t('language')}<select value={lang} onChange={e=>setLang(e.target.value as Lang)}><option value="ru">Русский</option><option value="en">English</option></select></label><label>{t('theme')}<select value={theme} onChange={e=>setTheme(e.target.value as 'light'|'dark')}><option value="light">{t('light')}</option><option value="dark">{t('dark')}</option></select></label></section><section className="panel padded"><h2>{t('about')}</h2><dl><dt>{t('version')}</dt><dd>{build?.version||t('unknown')}</dd><dt>{t('built')}</dt><dd>{build?.built_at||t('unknown')}</dd></dl></section><VaultSettings api={api} lang={lang} status={vaultStatus} onStatus={setVaultStatus}/><Integrations api={api} orgs={active} lang={lang}/><AgentPolicies api={api} orgs={active} lang={lang} onSessionLost={()=>handleFailure(new APIError(401,'unauthenticated'))}/></div>}
 </main>{footer}</div><dialog ref={dialog} onCancel={e=>{if(busy)e.preventDefault();else{setCreating(false);setError('')}}} aria-labelledby="create-title"><form onSubmit={createOrg}><div className="dialog-heading"><h2 id="create-title">{t('newOrg')}</h2></div><label>{t('orgName')}<input id="org-name" required autoFocus maxLength={255} value={orgName} onChange={e=>setOrgName(e.target.value)}/></label>{creating&&alert}<div className="dialog-actions"><button type="button" className="secondary" disabled={busy} onClick={()=>{setCreating(false);setError('')}}>{t('cancel')}</button><button className="primary" disabled={busy||!orgName.trim()}>{busy?t('loading'):t('create')}</button></div></form></dialog><dialog ref={editDialog} onCancel={e=>{if(busy)e.preventDefault();else{setEditing(null);setError('')}}} aria-labelledby="edit-title">{editing&&<form onSubmit={changeOrg}><h2 id="edit-title">{t(editing.action==='rename'?'editOrg':editing.action==='archive'?'deleteOrg':editing.action==='purge'?'purgeOrg':'restore')}</h2>{editing.action==='rename'?<label>{t('orgName')}<input id="edit-org-name" required maxLength={255} autoFocus value={orgName} onChange={e=>setOrgName(e.target.value)}/></label>:<><p><strong>{editing.org.name}</strong> · <span className="muted">{editing.org.id.slice(0,8)}</span></p>{editing.action==='purge'?<><p className="muted">{t('purgeWarning')}</p><fieldset className="purge-options"><legend>{t('cardDisposition')}</legend><label><input type="radio" name="purge-mode" value="detach" checked={purgeMode==='detach'} onChange={()=>{setPurgeMode('detach');setPurgeConfirmed(false)}}/><span>{t('purgeDetach')}</span></label><label><input type="radio" name="purge-mode" value="delete" checked={purgeMode==='delete'} onChange={()=>{setPurgeMode('delete');setPurgeConfirmed(false)}}/><span>{t('purgeDelete')}</span></label></fieldset><p className="muted">{impact?t('purgeCounts')+': '+impact.collections+' / '+impact.documents+' / '+impact.attachments+' / '+impact.staff+' / '+impact.departments+' / '+impact.locations+' / '+impact.assets+' / '+impact.stock_items+' / '+impact.stock_lots:t('loading')}</p><label className="purge-confirm"><input type="checkbox" checked={purgeConfirmed} disabled={!purgeMode} onChange={e=>setPurgeConfirmed(e.target.checked)}/><span>{t('purgeConfirm')}</span></label></>:<p className="muted">{t(editing.action==='archive'?'archiveConfirm':'restoreConfirm')}</p>}</>}{alert}<div className="dialog-actions"><button type="button" className="secondary" disabled={busy} onClick={()=>{setEditing(null);setError('')}}>{t('cancel')}</button><button className={['archive','purge'].includes(editing.action)?'danger primary':'primary'} disabled={busy||(editing.action==='rename'&&!orgName.trim())||(editing.action==='purge'&&(!purgeMode||!purgeConfirmed||!impact))}>{busy?t('loading'):t(editing.action==='rename'?'save':editing.action==='archive'?'deleteOrg':editing.action==='purge'?'purgeOrg':'restore')}</button></div></form>}</dialog></div>
}
createRoot(document.getElementById('root')!).render(<App/>);
