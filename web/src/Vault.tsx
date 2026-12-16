import VaultACL from './VaultACL';
import VaultRecord from './VaultRecord';
import type {VaultEntry} from './VaultRecord';
import {useEffect,useState} from 'react';
import type {Lang} from './i18n';
type Api=<T>(path:string,body?:object)=>Promise<T>;
type Org={id:string;name:string;role:string};
type Entry=VaultEntry&{org_id:string};
export default function Vault({api,org,orgs,scope,onScopeChange,lang,onSessionLost}:{api:Api;org:Org|undefined;orgs:Org[];scope:string;onScopeChange:(scope:string)=>void;lang:Lang;onSessionLost:()=>void}){
 const ru=lang==='ru';
 const [configured,setConfigured]=useState<boolean|null>(null),[items,setItems]=useState<Entry[]>([]),[loading,setLoading]=useState(true),[error,setError]=useState(false),[offset,setOffset]=useState(0),[refresh,setRefresh]=useState(0);
 useEffect(()=>{let alive=true;setLoading(true);setError(false);setItems([]);
 async function load(){try{const status=await api<{configured:boolean}>('/vault/status');if(!alive)return;setConfigured(status.configured);if(status.configured){const rows=await api<Entry[]>('/vault/catalog?org='+encodeURIComponent(org?.id||'')+'&offset='+offset);if(alive)setItems(rows)}}catch(e){if(alive){if((e as {status?:number}).status===401)onSessionLost();else setError(true)}}finally{if(alive)setLoading(false)}}
 void load();return()=>{alive=false}},[org?.id,offset,refresh]);
 const [modal,setModal]=useState<{mode:'create'|'replace'|'view';entry?:Entry;org:string}|null>(null);
 const [createOrg,setCreateOrg]=useState(false),[targetOrg,setTargetOrg]=useState('');
 const writableOrgs=orgs.filter(o=>['owner','admin','editor'].includes(o.role));
 const [grants,setGrants]=useState<Entry|null>(null);
 const labels=ru?['Просмотр карточки','Раскрытие','Изменение','Управление']:['Metadata','Reveal','Edit','Manage'];
 return <section className="panel padded vault-catalog">
 <div className="kb-page-head"><div><h2>Vault</h2><p className="muted">{ru?'Зашифрованное хранилище организации':'Encrypted organization vault'}</p></div><div className="row-actions">{configured&&(org?['owner','admin','editor'].includes(org.role):writableOrgs.length>0)&&<button className="primary" disabled={loading} onClick={()=>{if(org)setModal({mode:'create',org:org.id});else{setTargetOrg(writableOrgs[0]?.id||'');setCreateOrg(true)}}}>{ru?'Новая карточка':'New record'}</button>}<button disabled={loading} onClick={()=>setRefresh(n=>n+1)}>{ru?'Обновить':'Refresh'}</button></div></div>
 <label className="local-org-filter"><span>{ru?'Организация':'Organization'}</span><select id="vault-org" value={scope} onChange={e=>onScopeChange(e.target.value)}><option value="all">{ru?'Все организации':'All organizations'}</option>{orgs.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}</select></label>
 {loading?<p role="status">{ru?'Загрузка…':'Loading…'}</p>:error?<p className="error" role="alert">{ru?'Не удалось получить список. Проверьте доступ и настройки.':'Unable to load catalog. Check access and configuration.'}</p>:configured===false?<p className="muted">{ru?'Vault не настроен. Требуется отдельный файл мастер-ключа на сервере.':'Vault is not configured. A separate root key file is required on the server.'}</p>:<>
 <p className="muted">{ru?'Отображаются только карточки, на которые предоставлено право просмотра. Значения не загружаются.':'Only records with explicit metadata permission appear here. Values are not loaded.'}</p>
 {items.length?<div className="table-wrap"><table><thead><tr><th>{ru?'Название':'Name'}</th><th>{ru?'Организация':'Organization'}</th><th>{ru?'Версия':'Revision'}</th><th>{ru?'Права':'Permissions'}</th><th>{ru?'Изменено':'Updated'}</th><th/></tr></thead><tbody>{items.map(r=><tr key={r.id}><td><strong>{r.label}</strong></td><td>{orgs.find(o=>o.id===r.org_id)?.name||r.org_id}</td><td>{r.revision}</td><td>{labels.filter((_,i)=>r.permissions&(1<<i)).join(' · ')}</td><td>{new Date(r.updated_at).toLocaleString(ru?'ru-RU':'en-GB')}</td><td><div className="row-actions">{!!(r.permissions&2)&&<button onClick={()=>setModal({mode:'view',entry:r,org:r.org_id})}>{ru?'Открыть':'Open'}</button>}{!!(r.permissions&4)&&<button onClick={()=>setModal({mode:'replace',entry:r,org:r.org_id})}>{ru?'Заменить':'Replace'}</button>}{!!(r.permissions&8)&&<button onClick={()=>setGrants(r)}>{ru?'Права':'Access'}</button>}</div></td></tr>)}</tbody></table></div>:<p className="muted">{ru?'Нет доступных карточек.':'No accessible records.'}</p>}
 {(offset>0||items.length>=100)&&<div className="kb-pager"><button disabled={!offset} onClick={()=>setOffset(x=>x-100)}>{ru?'Назад':'Previous'}</button><button disabled={items.length<100||offset>=100000} onClick={()=>setOffset(x=>x+100)}>{ru?'Далее':'Next'}</button></div>}

 </>}
 {createOrg&&<dialog ref={el=>{if(el&&!el.open)el.showModal()}} onCancel={()=>setCreateOrg(false)} aria-label={ru?'Выбор организации':'Choose organization'}><form onSubmit={e=>{e.preventDefault();if(targetOrg){setCreateOrg(false);setModal({mode:'create',org:targetOrg})}}}><label>{ru?'Организация':'Organization'}<select required value={targetOrg} onChange={e=>setTargetOrg(e.target.value)}>{writableOrgs.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}</select></label><div className="dialog-actions"><button type="button" onClick={()=>setCreateOrg(false)}>{ru?'Отмена':'Cancel'}</button><button className="primary">{ru?'Продолжить':'Continue'}</button></div></form></dialog>}
 {modal&&<VaultRecord api={api} org={modal.org} entry={modal.entry} mode={modal.mode} lang={lang} onClose={()=>setModal(null)} onSaved={()=>{setModal(null);setRefresh(n=>n+1)}} onSessionLost={onSessionLost}/>}
 {grants&&<VaultACL api={api} org={grants.org_id} id={grants.id} label={grants.label} lang={lang} onClose={()=>setGrants(null)} onChanged={()=>setRefresh(n=>n+1)} onSessionLost={onSessionLost}/>}
 </section>
}
