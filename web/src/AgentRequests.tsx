import {useEffect,useRef,useState} from 'react';
import type {FormEvent} from 'react';
import type {Lang} from './i18n';
import {actorLabel,agentEventText,errCode,errText,fmtDate,isWriter,newKey,orgById,OrgFilter,Pill,requestErrorText,requestKindLabel,requestReasonLabel,requestStateLabel} from './agentCommon';
import type {Agent,Api,Org,RequestRow} from './agentCommon';
import {Modal} from './agentCommon';
import './agent.css';

const reqText={
 ru:{title:'Запросы агентам',bulk:'Массовый запуск',refresh:'Обновить',org:'Организация',state:'Состояние',kind:'Тип запроса',all:'Все',
 pending:'Ожидает',running:'Выполняется',succeeded:'Выполнена',failed:'Ошибка',canceled:'Отменена',
 inventory:'Инвентаризация',config:'Конфигурация',diagnostics:'Диагностика',update:'Обновление',
 reason_manual:'Ручной запуск',reason_bulk:'Массовый запуск',reason_schedule:'Расписание',reason_enroll:'Регистрация',
 agent:'Агент',reason:'Причина',created:'Создано',scheduled:'Запланировано',batch:'Пакет',actions:'Действия',detail:'Подробнее',cancelRequest:'Отменить',cancelSelected:'Отменить выбранные',selected:'Выбрано',
 loading:'Загрузка…',empty:'Запросов пока нет',emptyHint:'Запустите инвентаризацию в карточке агента или массовый запуск.',retry:'Повторить',error:'Не удалось выполнить операцию',
 prev:'Назад',next:'Далее',select:'Выбрать',chooseOrg:'Выберите организацию',chooseAgents:'Выберите хотя бы одного агента',noAgents:'В организации нет доступных агентов',
 maxAgents:'За один массовый запуск можно выбрать не более 100 агентов',selectPage:'Выбрать всех на странице',page:'Страница',bulkPageError:'Не удалось загрузить агентов',search:'Поиск',
 invalidJitter:'Jitter должен быть от 0 до 3600',jitter:'Jitter, секунд',bulkTitle:'Массовый запуск запросов',bulkHint:'Создаёт адресованные запросы пакетно с необязательным jitter. Срок действия и lease не используются.',
 singleCreated:'Запрос создан',bulkCreated:'Запросы созданы',singleCanceled:'Запрос отменён',bulkCanceled:'Запросы отменены',cancelConfirm:'Отменить выбранные запросы? Агент не начнёт их выполнение.',cancelSelectedConfirm:'Отменить выбранные запросы? Агент не начнёт их выполнение.',
 cancelTitle:'Отмена запроса',cancelBulkTitle:'Отмена запросов',close:'Закрыть',cancel:'Отмена',confirm:'Отменить',oneOrg:'Выберите запросы одной организации',
 detailTitle:'Запрос агента',events:'История переходов',result:'Результат',errorCode:'Причина ошибки',errorMessage:'Сообщение об ошибке',noEvents:'Событий нет',payload:'Параметры',loadingDetail:'Загрузка…'},
 en:{title:'Agent requests',bulk:'Bulk run',refresh:'Refresh',org:'Organization',state:'State',kind:'Request kind',all:'All',
 pending:'Pending',running:'Running',succeeded:'Succeeded',failed:'Failed',canceled:'Canceled',
 inventory:'Inventory',config:'Configuration',diagnostics:'Diagnostics',update:'Update',
 reason_manual:'Manual run',reason_bulk:'Bulk run',reason_schedule:'Schedule',reason_enroll:'Enrollment',
 agent:'Agent',reason:'Reason',created:'Created',scheduled:'Scheduled',batch:'Batch',actions:'Actions',detail:'Details',cancelRequest:'Cancel',cancelSelected:'Cancel selected',selected:'Selected',
 loading:'Loading…',empty:'No requests yet',emptyHint:'Run inventory from an agent card or use a bulk run.',retry:'Retry',error:'Operation failed',
 prev:'Previous',next:'Next',select:'Select',chooseOrg:'Select an organization',chooseAgents:'Select at least one agent',noAgents:'No accessible agents in this organization',
 maxAgents:'A single bulk run can select at most 100 agents',selectPage:'Select all on page',page:'Page',bulkPageError:'Could not load agents',search:'Search',
 invalidJitter:'Jitter must be 0..3600',jitter:'Jitter, seconds',bulkTitle:'Bulk request run',bulkHint:'Creates addressed requests as a batch with optional jitter. No expiry or lease is used.',
 singleCreated:'Request created',bulkCreated:'Requests created',singleCanceled:'Request canceled',bulkCanceled:'Requests canceled',cancelConfirm:'Cancel the selected requests? The agent will not start them.',cancelSelectedConfirm:'Cancel the selected requests? The agent will not start them.',
 cancelTitle:'Cancel request',cancelBulkTitle:'Cancel requests',close:'Close',cancel:'Cancel',confirm:'Cancel',oneOrg:'Select requests from one organization',
 detailTitle:'Agent request',events:'Transition history',result:'Result',errorCode:'Error reason',errorMessage:'Error message',noEvents:'No events',payload:'Payload',loadingDetail:'Loading…'}
};
type Confirm={title:string;text:string;label:string;danger?:boolean;run:(key:string)=>Promise<string|void>};

export function AgentRequests({api,orgs,lang,onSessionLost}:{api:Api;orgs:Org[];lang:Lang;onSessionLost:()=>void}){
 const t=reqText[lang],ru=lang==='ru';
 const writerOrgs=orgs.filter(isWriter);
 const [org,setOrg]=useState(''),[state,setState]=useState(''),[kind,setKind]=useState(''),[offset,setOffset]=useState(0);
 const [rows,setRows]=useState<RequestRow[]>([]),[agents,setAgents]=useState<Agent[]>([]),[loading,setLoading]=useState(false),[error,setError]=useState<unknown>(null);
 const [refresh,setRefresh]=useState(0),[notice,setNotice]=useState(''),[selected,setSelected]=useState<Set<string>>(new Set()),[selectError,setSelectError]=useState('');
 const [bulkOpen,setBulkOpen]=useState(false),[bulkOrg,setBulkOrg]=useState(''),[bulkKind,setBulkKind]=useState<'inventory'|'config'|'diagnostics'>('inventory'),[bulkJitter,setBulkJitter]=useState('0'),[bulkAgents,setBulkAgents]=useState<Agent[]>([]),[bulkSelected,setBulkSelected]=useState<Set<string>>(new Set());
 const [bulkOffset,setBulkOffset]=useState(0),[bulkQuery,setBulkQuery]=useState(''),[bulkLoading,setBulkLoading]=useState(false),[bulkListError,setBulkListError]=useState<unknown>(null);
 const [bulkError,setBulkError]=useState(''),[bulkBusy,setBulkBusy]=useState(false),[bulkKey,setBulkKey]=useState('');
 const [confirm,setConfirm]=useState<Confirm|null>(null),[confirmKey,setConfirmKey]=useState(''),[confirmBusy,setConfirmBusy]=useState(false),[confirmError,setConfirmError]=useState<unknown>(null);
 const [detail,setDetail]=useState<RequestRow|null>(null),[detailOpen,setDetailOpen]=useState(false),[detailLoading,setDetailLoading]=useState(false),[detailError,setDetailError]=useState<unknown>(null);
 useEffect(()=>{let alive=true;api<Agent[]>('/agents?offset=0').then(a=>{if(alive)setAgents(a)}).catch(()=>{});return()=>{alive=false}},[api,refresh]);
 useEffect(()=>{
  let alive=true;setLoading(true);setError(null);
  const p=new URLSearchParams();if(org)p.set('org_id',org);if(state)p.set('state',state);if(kind)p.set('kind',kind);p.set('offset',String(offset));
  api<RequestRow[]>('/agents/requests?'+p.toString()).then(x=>{if(alive){setRows(x);setLoading(false)}}).catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setError(e);setLoading(false)});
  return()=>{alive=false};
 },[api,org,state,kind,offset,refresh,onSessionLost]);
 useEffect(()=>{
  if(!bulkOpen||!bulkOrg){setBulkAgents([]);setBulkLoading(false);setBulkListError(null);return}
  let alive=true;setBulkLoading(true);setBulkListError(null);
  const p=new URLSearchParams({org_id:bulkOrg,offset:String(bulkOffset)});if(bulkQuery.trim())p.set('q',bulkQuery.trim());
  api<Agent[]>('/agents?'+p.toString()).then(a=>{if(alive){setBulkAgents(a);setBulkLoading(false)}}).catch(e=>{
   if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setBulkListError(e);setBulkAgents([]);setBulkLoading(false);
  });
  return()=>{alive=false};
 },[api,bulkOpen,bulkOrg,bulkOffset,bulkQuery,onSessionLost]);
 useEffect(()=>{setSelected(s=>{const next=new Set<string>();for(const r of rows)if(s.has(r.id)&&['pending','running'].includes(r.state))next.add(r.id);return next})},[rows]);
 const canWrite=(orgId:string)=>isWriter(orgById(orgs,orgId));
 const agentName=(id:string)=>agents.find(a=>a.id===id)?.hostname||id.slice(0,8);
 const reasonLabel=(r:string)=>{const v=(t as Record<string,string>)['reason_'+r];return v||r};
 function openBulk(){
  const first=writerOrgs[0]?.id||'';setBulkOrg(org&&writerOrgs.some(o=>o.id===org)?org:first);setBulkKind('inventory');setBulkJitter('0');setBulkSelected(new Set());setBulkOffset(0);setBulkQuery('');setBulkError('');setBulkKey(newKey());setBulkOpen(true);
 }
 function selectBulkPage(){
  const next=new Set(bulkSelected);
  for(const a of bulkAgents){
   if(a.archived_at||a.revoked_at||next.has(a.id))continue;
   if(next.size>=100)break;
   next.add(a.id);
  }
  setBulkSelected(next);setBulkError('');
 }
 async function submitBulk(e:FormEvent){
  e.preventDefault();if(bulkBusy)return;
  if(!bulkOrg){setBulkError(t.chooseOrg);return}
  if(!bulkSelected.size){setBulkError(t.chooseAgents);return}
  if(bulkSelected.size>100){setBulkError(t.maxAgents);return}
  const jitter=Number(bulkJitter);if(!Number.isInteger(jitter)||jitter<0||jitter>3600){setBulkError(t.invalidJitter);return}
  setBulkBusy(true);setBulkError('');
  try{
   await api('/agents/requests/bulk',{org_id:bulkOrg,agent_ids:Array.from(bulkSelected),kind:bulkKind,reason:'bulk',payload:{},jitter_seconds:jitter,request_key:bulkKey});
   setBulkOpen(false);setNotice(t.bulkCreated);setRefresh(x=>x+1);
  }catch(err){if(errCode(err)==='unauthenticated'){onSessionLost();return}setBulkError(errText(err,lang))}finally{setBulkBusy(false)}
 }
 function askCancel(ids:string[],bulk:boolean){
  if(!ids.length)return;setSelectError('');
  const orgsIn=new Set(ids.map(id=>rows.find(r=>r.id===id)?.org_id));
  if(orgsIn.size!==1){setSelectError(t.oneOrg);return}
  setDetailOpen(false);setConfirmKey(newKey());setConfirmError(null);
  setConfirm({title:bulk?t.cancelBulkTitle:t.cancelTitle,text:bulk?t.cancelSelectedConfirm:t.cancelConfirm,label:t.confirm,danger:true,run:async key=>{
   if(bulk)await api('/agents/requests/cancel-bulk',{ids,request_key:key});
   else await api<RequestRow>('/agents/requests/'+ids[0]+'/cancel',{request_key:key});
   setSelected(new Set());setRefresh(x=>x+1);
   return bulk?t.bulkCanceled:t.singleCanceled;
  }});
 }
 async function submitConfirm(e:FormEvent){
  e.preventDefault();if(!confirm||confirmBusy)return;setConfirmBusy(true);setConfirmError(null);
  try{const msg=await confirm.run(confirmKey);setConfirm(null);if(msg)setNotice(msg)}catch(err){if(errCode(err)==='unauthenticated'){onSessionLost();return}setConfirmError(err)}finally{setConfirmBusy(false)}
 }
 async function openDetail(id:string){
  setDetailOpen(true);setDetail(null);setDetailError(null);setDetailLoading(true);
  try{const d=await api<RequestRow>('/agents/requests/'+id);setDetail(d)}catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setDetailError(e)}finally{setDetailLoading(false)}
 }
 function toggleSelected(id:string,checked:boolean){setSelected(s=>{const n=new Set(s);if(checked)n.add(id);else n.delete(id);return n})}
 return <div className="agents-page">
  <div className="agent-page-head"><h1>{t.title}</h1>{writerOrgs.length>0&&<button id="agent-request-bulk" className="primary" onClick={openBulk}>{t.bulk}</button>}</div>
  <p className="agent-hint">{t.bulkHint}</p>
  <div className="agent-filters" role="search" aria-label={t.title}>
   <OrgFilter id="agent-request-f-org" orgs={orgs} value={org} lang={lang} onChange={v=>{setOrg(v);setOffset(0)}}/>
   <label className="agent-field"><span>{t.state}</span><select id="agent-request-f-state" value={state} onChange={e=>{setState(e.target.value);setOffset(0)}}>
    <option value="">{t.all}</option><option value="pending">{t.pending}</option><option value="running">{t.running}</option><option value="succeeded">{t.succeeded}</option><option value="failed">{t.failed}</option><option value="canceled">{t.canceled}</option></select></label>
   <label className="agent-field"><span>{t.kind}</span><select id="agent-request-f-kind" value={kind} onChange={e=>{setKind(e.target.value);setOffset(0)}}>
    <option value="">{t.all}</option><option value="inventory">{t.inventory}</option><option value="config">{t.config}</option><option value="diagnostics">{t.diagnostics}</option><option value="update">{t.update}</option></select></label>
   <button id="agent-request-cancel-selected" className="danger secondary" disabled={!selected.size||confirmBusy} onClick={()=>askCancel(Array.from(selected),true)}>{t.cancelSelected} ({selected.size})</button>
   <button onClick={()=>setRefresh(x=>x+1)} disabled={loading}>{t.refresh}</button>
  </div>
  {notice&&<p className="notice" role="status" id="agent-request-notice">{notice}</p>}
  {!!selectError&&<p className="error" role="alert">{selectError}</p>}
  {error?<div className="agent-state" role="alert"><p className="error">{errText(error,lang)}</p><button onClick={()=>setRefresh(x=>x+1)}>{t.retry}</button></div>
   :loading&&!rows.length?<div className="agent-state" role="status">{t.loading}</div>
   :!rows.length?<div className="agent-state agent-empty"><h2>{t.empty}</h2><p className="muted">{t.emptyHint}</p></div>
   :<div className="panel agent-table-wrap"><table className="agent-table" aria-label={t.title}><thead><tr>
    <th scope="col">{t.select}</th><th scope="col">{t.state}</th><th scope="col">{t.kind}</th><th scope="col">{t.agent}</th><th scope="col">{t.org}</th><th scope="col">{t.reason}</th><th scope="col">{t.created}</th><th scope="col">{t.batch}</th><th scope="col">{t.actions}</th></tr></thead>
    <tbody>{rows.map(r=>{const active=['pending','running'].includes(r.state);return <tr key={r.id} data-request-id={r.id}>
     <td><input type="checkbox" data-request-select={r.id} aria-label={t.select+' '+r.id} disabled={!active||!canWrite(r.org_id)} checked={selected.has(r.id)} onChange={e=>toggleSelected(r.id,e.target.checked)}/></td>
     <td><Pill state={r.state} label={t[r.state]}/></td><td>{t[r.kind]}</td><td>{agentName(r.agent_id)}</td><td>{orgById(orgs,r.org_id)?.name||'—'}</td>
     <td>{reasonLabel(r.reason)}</td><td>{fmtDate(r.created_at,lang)}</td><td>{r.batch_id?<code className="agent-mono">{r.batch_id.slice(0,8)}</code>:'—'}</td>
     <td className="agent-cell-actions"><div className="agent-row-actions"><button className="secondary" data-request-detail={r.id} onClick={()=>void openDetail(r.id)}>{t.detail}</button>{active&&canWrite(r.org_id)&&<button className="danger secondary" data-request-cancel={r.id} onClick={()=>askCancel([r.id],false)}>{t.cancelRequest}</button>}</div></td>
    </tr>})}</tbody></table></div>}
  <div className="agent-pager"><button disabled={!offset||loading} onClick={()=>setOffset(x=>Math.max(0,x-100))}>{t.prev}</button><button disabled={rows.length<100||loading} onClick={()=>setOffset(x=>x+100)}>{t.next}</button></div>
  <Modal open={bulkOpen} title={t.bulkTitle} onClose={()=>{if(!bulkBusy)setBulkOpen(false)}} busy={bulkBusy}>
   <form onSubmit={submitBulk}>
    <p className="muted">{t.bulkHint}</p>
    <label>{t.org}<select id="agent-bulk-org" required value={bulkOrg} onChange={e=>{setBulkOrg(e.target.value);setBulkOffset(0);setBulkQuery('');setBulkSelected(new Set());setBulkError('')}}>
     {!bulkOrg&&<option value="">{t.chooseOrg}</option>}{writerOrgs.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}</select></label>
    <label>{t.kind}<select id="agent-bulk-kind" value={bulkKind} onChange={e=>setBulkKind(e.target.value as typeof bulkKind)}>
     <option value="inventory">{t.inventory}</option><option value="config">{t.config}</option><option value="diagnostics">{t.diagnostics}</option></select></label>
    <label>{t.jitter}<input id="agent-bulk-jitter" type="number" min={0} max={3600} step={1} value={bulkJitter} onChange={e=>setBulkJitter(e.target.value)}/></label>
    <label>{t.search}<input id="agent-bulk-q" type="search" maxLength={255} value={bulkQuery} onChange={e=>{setBulkQuery(e.target.value);setBulkOffset(0)}}/></label>
    <fieldset className="agent-checks"><legend>{t.agent} ({bulkSelected.size} / 100)</legend>
     <div className="agent-bulk-tools"><button type="button" className="secondary" id="agent-bulk-select-page" disabled={bulkLoading||!bulkAgents.length||bulkSelected.size>=100} onClick={selectBulkPage}>{t.selectPage}</button></div>
     {bulkListError?<p className="error" role="alert">{errText(bulkListError,lang)}</p>:bulkLoading?<p className="muted" role="status">{t.loading}</p>:!bulkAgents.length?<p className="muted">{t.noAgents}</p>:bulkAgents.map(a=><label key={a.id} className="agent-check"><input type="checkbox" name="bulk-agent" value={a.id} checked={bulkSelected.has(a.id)} disabled={!!a.archived_at||!!a.revoked_at||(!bulkSelected.has(a.id)&&bulkSelected.size>=100)} onChange={e=>{const s=new Set(bulkSelected);if(e.target.checked)s.add(a.id);else s.delete(a.id);setBulkSelected(s);setBulkError('')}}/><span>{a.hostname} · {a.os} · {a.agent_version}{a.archived_at?(lang==='ru'?' · архив':' · archived'):''}{a.revoked_at?(lang==='ru'?' · отозван':' · revoked'):''}</span></label>)}
     <div className="agent-pager"><button type="button" id="agent-bulk-prev" disabled={!bulkOffset||bulkLoading} onClick={()=>setBulkOffset(x=>Math.max(0,x-100))}>{t.prev}</button><button type="button" id="agent-bulk-next" disabled={bulkLoading||bulkAgents.length<100} onClick={()=>setBulkOffset(x=>x+100)}>{t.next}</button></div>
    </fieldset>
    {bulkSelected.size>=100&&<p className="muted">{t.maxAgents}</p>}
    {bulkError&&<p className="error" role="alert">{bulkError}</p>}
    <div className="dialog-actions"><button type="button" disabled={bulkBusy} onClick={()=>setBulkOpen(false)}>{t.cancel}</button><button type="submit" className="primary" disabled={bulkBusy||!bulkSelected.size}>{bulkBusy?t.loading:t.bulk}</button></div>
   </form>
  </Modal>
  <Modal open={!!confirm} title={confirm?.title||''} onClose={()=>{if(!confirmBusy)setConfirm(null)}} busy={confirmBusy}>
   {confirm&&<form onSubmit={submitConfirm}><p>{confirm.text}</p>{!!confirmError&&<p className="error" role="alert">{errText(confirmError,lang)}</p>}<div className="dialog-actions"><button type="button" disabled={confirmBusy} onClick={()=>setConfirm(null)}>{t.cancel}</button><button type="submit" className="danger primary" disabled={confirmBusy}>{t.confirm}</button></div></form>}
  </Modal>
  <Modal open={detailOpen} title={t.detailTitle} onClose={()=>setDetailOpen(false)} busy={detailLoading}>
   <div id="agent-request-detail">
    {detailLoading?<p className="muted" role="status">{t.loadingDetail}</p>:detailError?<p className="error" role="alert">{errText(detailError,lang)}</p>:detail&&<>
     <dl className="agent-facts"><dt>ID</dt><dd><code className="agent-mono">{detail.id}</code></dd><dt>{t.kind}</dt><dd>{requestKindLabel(detail.kind,lang)}</dd><dt>{t.state}</dt><dd><Pill state={detail.state} label={requestStateLabel(detail.state,lang)}/></dd><dt>{t.agent}</dt><dd>{agentName(detail.agent_id)}</dd><dt>{t.org}</dt><dd>{orgById(orgs,detail.org_id)?.name||'—'}</dd><dt>{t.reason}</dt><dd>{requestReasonLabel(detail.reason,lang)}</dd><dt>{t.created}</dt><dd>{fmtDate(detail.created_at,lang)}</dd><dt>{t.scheduled}</dt><dd>{fmtDate(detail.scheduled_for,lang)}</dd><dt>{t.batch}</dt><dd>{detail.batch_id||'—'}</dd>{(detail.error_code||detail.error_message)&&<><dt>{t.errorCode}</dt><dd>{requestErrorText(detail.error_code,detail.error_message,lang)}</dd></>}</dl>
     <h3>{t.payload}</h3><pre className="agent-json">{JSON.stringify(detail.payload,null,2)}</pre>
     {detail.result&&<><h3>{t.result}</h3><pre className="agent-json">{JSON.stringify(detail.result,null,2)}</pre></>}
     <h3>{t.events}</h3>{detail.events?.length?<div className="agent-list">{detail.events.map(e=><div className="agent-list-item" key={e.id}><div><strong>{agentEventText({kind:'request',...e,action:e.to_state,request_kind:detail.kind,request_reason:detail.reason},lang)}</strong><div className="muted">{fmtDate(e.occurred_at,lang)} · {actorLabel(e.actor_type,lang)}</div></div></div>)}</div>:<p className="muted">{t.noEvents}</p>}
     {['pending','running'].includes(detail.state)&&canWrite(detail.org_id)&&<div className="agent-row-actions"><button className="danger secondary" onClick={()=>askCancel([detail.id],false)}>{t.cancelRequest}</button><button type="button" onClick={()=>setDetailOpen(false)}>{t.close}</button></div>}
     {!['pending','running'].includes(detail.state)&&<div className="dialog-actions"><button type="button" onClick={()=>setDetailOpen(false)}>{t.close}</button></div>}
    </>}
   </div>
  </Modal>
 </div>;
}
