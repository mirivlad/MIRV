import {useEffect,useState} from 'react';
import type {Lang} from './i18n';
import {errCode,errText,isAdmin,newKey} from './agentCommon';
import type {Api,Org} from './agentCommon';

type Policy={org_id:string;auto_create_unrecorded:boolean;retention_days:number;version:number;role?:string};

const labels={
 ru:{title:'Политики обнаруженных устройств',hint:'Автосоздание учётных карточек для новых систем выключено по умолчанию. При включении оно разрешено только для систем с сильными идентификаторами и повторной проверкой; склад не требуется.',
  loading:'Загрузка…',retry:'Повторить',refresh:'Обновить',save:'Сохранить политику',saved:'Политика сохранена',saving:'Сохранение…',
  autoCreate:'Автоматически создавать карточку для нового ПК',needWrite:'Только владелец или администратор организации может менять политику.',readOnly:'Только чтение',
  noOrgs:'Нет доступных организаций',error:'Не удалось выполнить действие'},
 en:{title:'Discovered-device policies',hint:'Automatic creation of accounting cards for new systems is off by default. When enabled it is limited to systems with strong identifiers and a recheck; no stock is required.',
  loading:'Loading…',retry:'Retry',refresh:'Refresh',save:'Save policy',saved:'Policy saved',saving:'Saving…',
  autoCreate:'Automatically create a card for a new PC',needWrite:'Only an organization owner or administrator can change the policy.',readOnly:'Read only',
  noOrgs:'No accessible organizations',error:'Action failed'}
};

export function AgentPolicies({api,orgs,lang,onSessionLost}:{api:Api;orgs:Org[];lang:Lang;onSessionLost:()=>void}){
 const t=labels[lang];
 const [policies,setPolicies]=useState<Record<string,Policy>>({});
 const [loading,setLoading]=useState(true),[error,setError]=useState<unknown>(null),[notice,setNotice]=useState('');
 const [refresh,setRefresh]=useState(0),[saving,setSaving]=useState('');
 useEffect(()=>{
  let alive=true;setLoading(true);setError(null);
  Promise.all(orgs.map(async o=>[o.id,await api<Policy>('/agents/policies/'+o.id)] as const))
   .then(entries=>{if(alive){setPolicies(Object.fromEntries(entries));setLoading(false)}})
   .catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setError(e);setLoading(false)});
  return()=>{alive=false};
 },[api,orgs,refresh,onSessionLost]);
 async function save(orgId:string){
  const pol=policies[orgId];if(!pol||saving)return;const o=orgs.find(x=>x.id===orgId);if(!isAdmin(o))return;
  setSaving(orgId);setError(null);setNotice('');
  try{
   const saved=await api<Policy>('/agents/policies/'+orgId,{auto_create_unrecorded:pol.auto_create_unrecorded,
    retention_days:pol.retention_days??365,version:pol.version,request_key:newKey()});
   setPolicies(prev=>({...prev,[orgId]:saved}));setNotice(t.saved);
  }catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setError(e)}
  finally{setSaving('')}
 }
 return <section className="panel padded agent-policies" aria-labelledby="agent-policies-heading">
  <div className="agent-section-head"><div><h2 id="agent-policies-heading">{t.title}</h2><p className="agent-hint">{t.hint}</p></div>
   <button type="button" onClick={()=>setRefresh(x=>x+1)} disabled={loading}>{t.refresh}</button></div>
  {!!error&&<p className="error" role="alert">{errCode(error)?errText(error,lang):t.error} <button type="button" onClick={()=>setRefresh(x=>x+1)}>{t.retry}</button></p>}
  {!!notice&&<p className="notice" role="status" id="agent-policy-notice">{notice}</p>}
  {loading&&!orgs.length?<p role="status">{t.loading}</p>:!orgs.length?<p className="muted">{t.noOrgs}</p>:
   <div className="agent-policy-grid">{orgs.map(o=>{
    const pol=policies[o.id];if(!pol)return null;const admin=isAdmin(o);const busy=saving===o.id;
    return <section className="agent-policy-card" key={o.id} data-policy-org={o.id}>
     <strong>{o.name}</strong>
     <label className="agent-check"><input type="checkbox" id={'agent-policy-auto-'+o.id} checked={pol.auto_create_unrecorded}
      disabled={!admin||busy} onChange={e=>setPolicies(prev=>({...prev,[o.id]:{...pol,auto_create_unrecorded:e.target.checked}}))}/><span>{t.autoCreate}</span></label>
     <div className="agent-row-actions">{admin?<button type="button" id={'agent-policy-save-'+o.id} data-policy-save={o.id} disabled={busy} onClick={()=>void save(o.id)}>{busy?t.saving:t.save}</button>:<span className="muted">{t.readOnly}</span>}</div>
    </section>;
   })}</div>}
  {orgs.length>0&&!orgs.some(o=>isAdmin(o))&&<p className="muted">{t.needWrite}</p>}
 </section>;
}
