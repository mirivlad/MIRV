import {useState,useEffect,useRef} from 'react';
import type {FormEvent,ReactNode} from 'react';
import {createRoot} from 'react-dom/client';
import {ru,en} from './i18n';
import type {Key,Lang} from './i18n';
import './style.css';

type User={id:string;username:string;display_name:string;instance_admin:boolean};
type Org={id:string;name:string;role:'owner'|'admin'|'editor'|'viewer'};
type Build={version:string;commit:string;built_at:string;repository:string};
type Page='overview'|'organizations'|'settings';
const repo='https://github.com/mirivlad/MIRV';
const icons:Record<string,ReactNode>={
 overview:<><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></>,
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
 github:<><path d="M9 19c-4 1-4-2-6-2m12 5v-4c0-1-.3-2-1-2 4-.5 6-2 6-6 0-1-.4-3-1.5-4 .2-1 .2-2-.5-3-2 0-3 1-4 1a14 14 0 00-6 0C7 4 6 3 4 3c-.7 1-.7 2-.5 3C2.4 7 2 9 2 10c0 4 2 5.5 6 6-.7.5-1 1-1 2v4"/></>
};
function Icon({name}:{name:string}){return <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">{icons[name]}</svg>}
function Brand(){return <div className="brand"><img src="/mark.svg" alt="" width="38" height="38"/><div><strong>M.I.R.V.</strong><small>Built to remember.</small></div></div>}
function pref<T extends string>(key:string,options:readonly T[],fallback:T):T{try{const v=localStorage.getItem(key);return options.includes(v as T)?v as T:fallback}catch{return fallback}}
function remember(key:string,value:string){try{localStorage.setItem(key,value)}catch{/* storage unavailable */}}
class APIError extends Error{constructor(readonly status:number,code:string){super(code)}}
async function api<T>(path:string,body?:object):Promise<T>{
 const response=await fetch('/api/v1'+path,{credentials:'same-origin',cache:'no-store',...(body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-MIRV-CSRF':'1'},body:JSON.stringify(body)})});
 const data=await response.json().catch(()=>null);
 if(!response.ok)throw new APIError(response.status,data?.error||'unavailable');
 return data as T;
}
function App(){
 const [lang,setLang]=useState<Lang>(()=>pref('mirv.lang',['ru','en'],'ru'));
 const [theme,setTheme]=useState<'light'|'dark'>(()=>pref('mirv.theme',['light','dark'],matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'));
 const t=(k:Key)=>(lang==='ru'?ru:en)[k];
 const [build,setBuild]=useState<Build|null>(null),[user,setUser]=useState<User|null>(null),[orgs,setOrgs]=useState<Org[]>([]);
 const [status,setStatus]=useState<'loading'|'ready'|'error'>('loading');
 const [page,setPage]=useState<Page>('overview'),[scope,setScope]=useState('all'),[query,setQuery]=useState('');
 const [menu,setMenu]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
 const [username,setUsername]=useState(''),[password,setPassword]=useState(''),[orgName,setOrgName]=useState('');
 const [creating,setCreating]=useState(false);
 const requestKey=useRef<{name:string;key:string}|null>(null);
 const dialog=useRef<HTMLDialogElement>(null),searchRef=useRef<HTMLInputElement>(null);
 const errorText=(e:unknown)=>e instanceof APIError?e.message:'unavailable';
 const translated=(s:string)=>s in ru?t(s as Key):t('unavailable');
 useEffect(()=>{document.documentElement.lang=lang;remember('mirv.lang',lang)},[lang]);
 useEffect(()=>{document.documentElement.dataset.theme=theme;remember('mirv.theme',theme)},[theme]);
 useEffect(()=>{api<Build>('/build').then(setBuild).catch(()=>{});void refresh()},[]);
 useEffect(()=>{if(creating)dialog.current?.showModal();else dialog.current?.close()},[creating]);
 useEffect(()=>{const fn=(e:KeyboardEvent)=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&user){e.preventDefault();setPage('organizations');setScope('all');requestAnimationFrame(()=>searchRef.current?.focus())}if(e.key==='Escape')setMenu(false)};window.addEventListener('keydown',fn);return()=>window.removeEventListener('keydown',fn)},[user]);
 async function refresh(){setStatus('loading');setError('');try{const u=await api<User>('/auth/me');const items=await api<Org[]>('/organizations');setUser(u);setOrgs(items);setScope('all');setStatus('ready')}catch(e){if(e instanceof APIError&&e.status===401){setUser(null);setOrgs([]);setStatus('ready')}else setStatus('error')}}
 function handleFailure(e:unknown){if(e instanceof APIError&&e.status===401&&user){setUser(null);setOrgs([]);setCreating(false);setScope('all');setPage('overview')}setError(errorText(e))}
 async function login(e:FormEvent){e.preventDefault();setBusy(true);setError('');try{await api('/auth/login',{username:username.trim(),password});setPassword('');await refresh()}catch(e){handleFailure(e)}finally{setBusy(false)}}
 async function logout(){setBusy(true);setError('');try{await api('/auth/logout',{});setUser(null);setOrgs([]);setScope('all');setPage('overview');setNotice('')}catch(e){handleFailure(e)}finally{setBusy(false)}}
 async function createOrg(e:FormEvent){e.preventDefault();const name=orgName.trim();if(!name)return;setBusy(true);setError('');
  if(requestKey.current?.name!==name)requestKey.current={name,key:crypto.randomUUID()};
  try{const org=await api<Org>('/organizations',{name,request_key:requestKey.current.key});setOrgs(items=>[...items.filter(x=>x.id!==org.id),org].sort((a,b)=>a.name.localeCompare(b.name)));setScope(org.id);setPage('organizations');setCreating(false);setOrgName('');requestKey.current=null;setNotice('orgCreated')}catch(e){handleFailure(e)}finally{setBusy(false)}}
 function navigate(p:Page){setPage(p);setMenu(false);setError('');setNotice('')}
 function openCreate(){setOrgName('');setError('');setCreating(true)}
 const controls=<div className="controls"><button type="button" className="icon-button" id="locale" aria-label={t('switchLanguage')} onClick={()=>setLang(lang==='ru'?'en':'ru')}>{lang==='ru'?'EN':'RU'}</button><button type="button" className="icon-button" id="theme" aria-label={t('switchTheme')} title={t('switchTheme')} onClick={()=>setTheme(theme==='dark'?'light':'dark')}><Icon name={theme==='dark'?'sun':'moon'}/></button></div>;
 const hash=build?.commit&&/^[a-f0-9]{7,64}$/.test(build.commit)?build.commit:null;
 const footer=<footer><div><b>M.I.R.V.</b> <span>·</span> <span>{build?.version||t('unknown')}</span> <span>·</span> {hash?<a href={repo+'/commit/'+hash} title={hash}>{hash.slice(0,7)}</a>:<span>{t('unknown')}</span>} {build?.built_at&&build.built_at!=='unknown'&&<span className="build-date">· {build.built_at}</span>}</div><a href={repo} className="github"><Icon name="github"/>GitHub</a></footer>;
 const alert=error&&<p className="error" role="alert">{translated(error)}</p>;
 if(status!=='ready'||!user)return <div className="auth-shell"><header><Brand/>{controls}</header><main className="auth-main"><section className="auth-card"><div className="eyebrow">{t('foundation')} · {t('preview')}</div><h1>{status==='loading'?t('loading'):status==='error'?t('unavailable'):t('login')}</h1>{status==='error'?<button className="primary" onClick={()=>void refresh()}>{t('retry')}</button>:status==='ready'&&<><p className="muted">{t('loginHint')}</p><form onSubmit={login}><label>{t('username')}<input id="username" name="username" autoComplete="username" required maxLength={128} value={username} onChange={e=>setUsername(e.target.value)}/></label><label>{t('password')}<input id="password" name="password" type="password" autoComplete="current-password" required maxLength={1024} value={password} onChange={e=>setPassword(e.target.value)}/></label>{alert}<button className="primary full" disabled={busy}>{busy?t('loading'):t('signIn')}</button></form><p className="setup">{t('firstSetup')} <a href={repo+'/blob/main/docs/deployment.md'}>{t('installation')}</a></p></>}</section></main>{footer}</div>;
 const selected=orgs.find(o=>o.id===scope);
 const visible=orgs.filter(o=>(scope==='all'||o.id===scope)&&o.name.toLocaleLowerCase().includes(query.toLocaleLowerCase()));
 return <div className="shell"><a href="#main" className="skip">{t('skip')}</a>{menu&&<button className="backdrop" aria-label={t('close')} onClick={()=>setMenu(false)}/>}<aside className={menu?'open':''}><Brand/><nav aria-label={t('workspace')}><span className="nav-heading">{t('workspace')}</span>{(['overview','organizations'] as Page[]).map(p=><button key={p} aria-current={page===p?'page':undefined} onClick={()=>navigate(p)}><Icon name={p}/>{t(p)}</button>)}<span className="nav-heading">{t('modules')}</span>{(['runbooks','inventory','stock','vault','integrations'] as Key[]).map(p=><div className="future" key={p} title={t('moduleHint')}><Icon name={p}/>{t(p)}<span className="future-dot" aria-label={t('next')}/></div>)}<span className="nav-heading">{t('system')}</span><button aria-current={page==='settings'?'page':undefined} onClick={()=>navigate('settings')}><Icon name="settings"/>{t('settings')}</button></nav><div className="side-end"><span className="version-dot"/>Foundation · {t('preview')}</div></aside><div className="workspace"><header><button id="menu" className="icon-button mobile-menu" aria-label={t('openMenu')} aria-expanded={menu} onClick={()=>setMenu(!menu)}><Icon name="menu"/></button><label className="org-select"><span>{t('selectOrg')}</span><select id="org" value={scope} onChange={e=>{setScope(e.target.value);setQuery('');setNotice('')}}><option value="all">{t('allOrgs')}</option>{orgs.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}</select></label><div className="header-right">{controls}<div className="account"><div className="avatar">{user.display_name.slice(0,1).toUpperCase()}</div><span>{user.display_name}</span><button className="icon-button" id="logout" aria-label={t('signOut')} title={t('signOut')} disabled={busy} onClick={()=>void logout()}><Icon name="logout"/></button></div></div></header><main id="main" tabIndex={-1}>
 <div className="page-heading"><div><h1>{t(page)}</h1><p className="muted">{selected?.name||t('allOrgs')}</p></div>{user.instance_admin&&page!=='settings'&&<button className="primary" id="create-org" onClick={openCreate}><Icon name="plus"/>{t('newOrg')}</button>}</div>{!creating&&alert}{notice&&<p role="status" className="notice">{t(notice as Key)}</p>}
 {page==='overview'&&<><section className="panel welcome"><div><div className="eyebrow">M.I.R.V. / FOUNDATION</div><h2>{t('welcome')}</h2><p className="muted">{t('description')}</p></div><img src="/mark.svg" width="64" height="64" alt=""/></section><section className="panel summary"><h2>{t('myOrgs')}</h2><div className="count">{orgs.length}</div><button className="secondary" onClick={()=>navigate('organizations')}>{t('organizations')} →</button></section></>}
 {page==='organizations'&&<section className="panel"><div className="table-tools"><label className="search"><Icon name="search"/><input ref={searchRef} value={query} onChange={e=>setQuery(e.target.value)} placeholder={t('search')} aria-label={t('search')}/><kbd>Ctrl K</kbd></label><span className="muted">{visible.length} / {orgs.length}</span></div>{visible.length?<div className="table-wrap"><table><thead><tr><th>{t('name')}</th><th>{t('role')}</th><th/></tr></thead><tbody>{visible.map(o=><tr key={o.id}><td><span className="org-cell"><Icon name="organizations"/>{o.name}</span></td><td>{t(o.role)}</td><td><button className="secondary" onClick={()=>{setScope(o.id);setQuery('')}}>{t('changeScope')}</button></td></tr>)}</tbody></table></div>:<div className="empty"><Icon name="organizations"/><h2>{orgs.length?t('noMatches'):t('noOrgs')}</h2><p className="muted">{orgs.length?'':user.instance_admin?t('noOrgsHint'):t('noOrgAccess')}</p>{!orgs.length&&user.instance_admin&&<button className="primary" onClick={openCreate}>{t('newOrg')}</button>}</div>}</section>}
 {page==='settings'&&<div className="settings-grid"><section className="panel padded"><h2>{t('account')}</h2><dl><dt>{t('username')}</dt><dd>{user.username}</dd><dt>{t('role')}</dt><dd>{t(user.instance_admin?'instanceAdmin':'member')}</dd></dl><p className="muted">{t('accountHint')}</p></section><section className="panel padded"><h2>{t('settings')}</h2><label>{t('language')}<select value={lang} onChange={e=>setLang(e.target.value as Lang)}><option value="ru">Русский</option><option value="en">English</option></select></label><label>{t('theme')}<select value={theme} onChange={e=>setTheme(e.target.value as 'light'|'dark')}><option value="light">{t('light')}</option><option value="dark">{t('dark')}</option></select></label></section><section className="panel padded"><h2>{t('about')}</h2><dl><dt>{t('version')}</dt><dd>{build?.version||t('unknown')}</dd><dt>{t('built')}</dt><dd>{build?.built_at||t('unknown')}</dd></dl></section></div>}
 </main>{footer}</div><dialog ref={dialog} onCancel={e=>{if(busy)e.preventDefault();else{setCreating(false);setError('')}}} aria-labelledby="create-title"><form onSubmit={createOrg}><div className="dialog-heading"><h2 id="create-title">{t('newOrg')}</h2></div><label>{t('orgName')}<input id="org-name" required autoFocus maxLength={255} value={orgName} onChange={e=>setOrgName(e.target.value)}/></label>{creating&&alert}<div className="dialog-actions"><button type="button" className="secondary" disabled={busy} onClick={()=>{setCreating(false);setError('')}}>{t('cancel')}</button><button className="primary" disabled={busy||!orgName.trim()}>{busy?t('loading'):t('create')}</button></div></form></dialog></div>
}
createRoot(document.getElementById('root')!).render(<App/>);
