import {useEffect,useState} from 'react';
import type {FormEvent} from 'react';
import type {Lang} from './i18n';
import {errCode,errText,isAdmin,isWriter,newKey,orgById,OrgFilter,Pill,scheduleSummary} from './agentCommon';
import type {Agent,Api,GroupRow,Org,Schedule,User} from './agentCommon';
import {Modal} from './agentCommon';
import './agent.css';

const schedText={
 ru:{title:'Расписания',create:'Создать расписание',edit:'Изменить',delete:'Удалить',org:'Организация',scope:'Область',all:'Все',global:'Глобальное (instance)',
 orgScope:'Организация',groupScope:'Группа агентов',agentScope:'Индивидуальное для агента',kind:'Тип расписания',interval:'Интервал',time:'Время',cron:'CRON',
 intervalSeconds:'Интервал, секунд',timeOfDay:'Время (ЧЧ:ММ)',cronExpr:'CRON (5 полей)',timezone:'Часовой пояс',jitter:'Jitter, секунд',enabled:'Включено',disabled:'Отключено',
 summary:'Расписание',empty:'Правил расписания нет',loading:'Загрузка…',retry:'Повторить',refresh:'Обновить',prev:'Назад',next:'Далее',target:'Цель',groupTarget:'Группа',agentTarget:'Агент',
 chooseTarget:'Выберите цель',chooseOrg:'Выберите организацию',invalidInterval:'Интервал должен быть целым числом от 60 секунд',invalidTime:'Время должно быть в формате ЧЧ:ММ',invalidCron:'CRON должен содержать 5 полей',invalidJitter:'Jitter должен быть от 0 до 3600',invalidTimezone:'Укажите часовой пояс',
 search:'Поиск по имени',targetError:'Не удалось загрузить список целей',previewError:'Не удалось загрузить список агентов',page:'Страница',
 save:'Сохранить',cancel:'Отмена',confirmDelete:'Удалить правило расписания? Чтобы вернуть наследование более низкого уровня, удалите переопределение.',
 scheduleSaved:'Расписание сохранено',scheduleDeleted:'Расписание удалено',effective:'Эффективное расписание',effectiveFor:'Показать эффективное для',noAgents:'Нет доступных агентов',noSchedule:'Нет правила',inherited:'Источник',source:'Источник',
 confirmTitle:'Удалить расписание',createTitle:'Новое расписание',editTitle:'Изменить расписание',loadingGroups:'Загрузка…',precedence:'Приоритет: индивидуальное > группа > организация > глобальное. Отключённое правило — явный override; удалите правило, чтобы вернуть наследование.',version:'Версия'},
 en:{title:'Schedules',create:'Create schedule',edit:'Edit',delete:'Delete',org:'Organization',scope:'Scope',all:'All',global:'Global (instance)',
 orgScope:'Organization',groupScope:'Agent group',agentScope:'Individual agent',kind:'Schedule kind',interval:'Interval',time:'Time',cron:'CRON',
 intervalSeconds:'Interval, seconds',timeOfDay:'Time (HH:MM)',cronExpr:'CRON (5 fields)',timezone:'Timezone',jitter:'Jitter, seconds',enabled:'Enabled',disabled:'Disabled',
 summary:'Schedule',empty:'No schedule rules yet',loading:'Loading…',retry:'Retry',refresh:'Refresh',prev:'Previous',next:'Next',target:'Target',groupTarget:'Group',agentTarget:'Agent',
 chooseTarget:'Select a target',chooseOrg:'Select an organization',invalidInterval:'Interval must be an integer >= 60 seconds',invalidTime:'Time must be HH:MM',invalidCron:'CRON must contain 5 fields',invalidJitter:'Jitter must be 0..3600',invalidTimezone:'Enter a timezone',
 search:'Search by name',targetError:'Could not load targets',previewError:'Could not load agents',page:'Page',
 save:'Save',cancel:'Cancel',confirmDelete:'Delete this schedule rule? Delete the override to restore lower-level inheritance.',
 scheduleSaved:'Schedule saved',scheduleDeleted:'Schedule deleted',effective:'Effective schedule',effectiveFor:'Show effective for',noAgents:'No accessible agents',noSchedule:'No rule',inherited:'Source',source:'Source',
 confirmTitle:'Delete schedule',createTitle:'New schedule',editTitle:'Edit schedule',loadingGroups:'Loading…',precedence:'Priority: individual > group > organization > global. A disabled rule is an explicit override; delete it to restore inheritance.',version:'Version'}
};
type FormState={scopeType:'global'|'org'|'group'|'agent';orgId:string;scopeId:string;kind:'interval'|'time'|'cron';intervalSeconds:string;timeOfDay:string;cronExpr:string;timezone:string;jitter:string;enabled:boolean};

export function AgentSchedules({api,orgs,user,lang,onSessionLost}:{api:Api;orgs:Org[];user:User;lang:Lang;onSessionLost:()=>void}){
 const t=schedText[lang],ru=lang==='ru';
 const adminOrgs=orgs.filter(isAdmin),writerOrgs=orgs.filter(isWriter);
 const [org,setOrg]=useState(''),[scopeFilter,setScopeFilter]=useState(''),[offset,setOffset]=useState(0);
 const [rows,setRows]=useState<Schedule[]>([]),[groups,setGroups]=useState<GroupRow[]>([]),[agents,setAgents]=useState<Agent[]>([]);
 const [knownNames,setKnownNames]=useState<Record<string,string>>({});
 const [loading,setLoading]=useState(false),[error,setError]=useState<unknown>(null),[refresh,setRefresh]=useState(0),[notice,setNotice]=useState('');
 const [previewId,setPreviewId]=useState(''),[preview,setPreview]=useState<Agent|null>(null),[previewError,setPreviewError]=useState<unknown>(null);
 const [previewAgents,setPreviewAgents]=useState<Agent[]>([]),[previewOffset,setPreviewOffset]=useState(0),[previewLoading,setPreviewLoading]=useState(false),[previewListError,setPreviewListError]=useState<unknown>(null);
 const [targetRows,setTargetRows]=useState<{id:string;label:string}[]>([]),[targetOffset,setTargetOffset]=useState(0),[targetQuery,setTargetQuery]=useState(''),[targetLoading,setTargetLoading]=useState(false),[targetError,setTargetError]=useState<unknown>(null);
 const [modal,setModal]=useState<{mode:'create'|'update';target?:Schedule}|null>(null),[form,setForm]=useState<FormState>({scopeType:'org',orgId:'',scopeId:'',kind:'time',intervalSeconds:'3600',timeOfDay:'03:00',cronExpr:'0 3 * * *',timezone:'UTC',jitter:'300',enabled:true});
 const [formError,setFormError]=useState(''),[busy,setBusy]=useState(false),[reqKey,setReqKey]=useState('');
 const [deleteTarget,setDeleteTarget]=useState<Schedule|null>(null),[deleteBusy,setDeleteBusy]=useState(false),[deleteError,setDeleteError]=useState<unknown>(null);
 const canCreate=user.instance_admin||writerOrgs.length>0;
 useEffect(()=>{
  let alive=true;
  api<GroupRow[]>('/agents/groups?offset=0').then(g=>{if(alive){setGroups(g)}}).catch(()=>{});
  api<Agent[]>('/agents?offset=0').then(a=>{if(alive){setAgents(a)}}).catch(()=>{});
  return()=>{alive=false};
 },[api,refresh]);
 useEffect(()=>{
  let alive=true;setLoading(true);setError(null);
  const p=new URLSearchParams();if(org)p.set('org_id',org);if(scopeFilter)p.set('scope_type',scopeFilter);p.set('offset',String(offset));
  api<Schedule[]>('/agents/schedules?'+p.toString()).then(x=>{if(alive){setRows(x);setLoading(false)}}).catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setError(e);setLoading(false)});
  return()=>{alive=false};
 },[api,org,scopeFilter,offset,refresh,onSessionLost]);
 useEffect(()=>{setPreviewOffset(0);setPreviewId('')},[org]);
 useEffect(()=>{
  let alive=true;setPreviewLoading(true);setPreviewListError(null);
  const p=new URLSearchParams({offset:String(previewOffset)});if(org)p.set('org_id',org);
  api<Agent[]>('/agents?'+p.toString()).then(list=>{
   if(!alive)return;setPreviewAgents(list);setPreviewLoading(false);
   setKnownNames(n=>{const next={...n};for(const a of list)next[a.id]=a.hostname;return next});
   setPreviewId(old=>old||(list[0]?.id||''));
  }).catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setPreviewListError(e);setPreviewAgents([]);setPreviewLoading(false)});
  return()=>{alive=false};
 },[api,org,previewOffset,refresh,onSessionLost]);
 useEffect(()=>{
  let alive=true;setPreview(null);setPreviewError(null);
  if(!previewId)return;
  api<Agent>('/agents/'+previewId).then(a=>{if(alive)setPreview(a)}).catch(e=>{if(alive)setPreviewError(e)});
  return()=>{alive=false};
 },[api,previewId,refresh]);
 useEffect(()=>{
  if(!modal||(form.scopeType!=='group'&&form.scopeType!=='agent')||!form.orgId){setTargetRows([]);setTargetLoading(false);setTargetError(null);return}
  let alive=true;setTargetLoading(true);setTargetError(null);
  const p=new URLSearchParams({org_id:form.orgId,offset:String(targetOffset)});
  if(form.scopeType==='agent'&&targetQuery.trim())p.set('q',targetQuery.trim());
  const path=form.scopeType==='group'?'/agents/groups?'+p.toString():'/agents?'+p.toString();
  api<(GroupRow|Agent)[]>(path).then(list=>{
   if(!alive)return;
   const options=list.map(item=>form.scopeType==='group'?{id:item.id,label:(item as GroupRow).name}:{id:item.id,label:(item as Agent).hostname});
   setTargetRows(options);setTargetLoading(false);
   setKnownNames(n=>{const next={...n};for(const item of list)if(form.scopeType==='group')next[item.id]=(item as GroupRow).name;else next[item.id]=(item as Agent).hostname;return next});
   setForm(f=>f.scopeId?f:{...f,scopeId:options[0]?.id||''});
  }).catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setTargetError(e);setTargetRows([]);setTargetLoading(false)});
  return()=>{alive=false};
 },[api,modal,form.scopeType,form.orgId,targetOffset,targetQuery,onSessionLost]);
 function canWrite(s:Schedule){
  if(s.scope_type==='global')return user.instance_admin;
  const o=orgById(orgs,s.org_id||'');
  return s.scope_type==='org'?isAdmin(o):isWriter(o);
 }
 function scopeName(s:Schedule){
  if(s.scope_type==='global')return t.global;
  const orgName=orgById(orgs,s.org_id||'')?.name||s.org_id||'—';
  if(s.scope_type==='org')return t.orgScope+': '+orgName;
  if(s.scope_type==='group')return t.groupScope+': '+(knownNames[s.scope_id||'']||groups.find(g=>g.id===s.scope_id)?.name||s.scope_id||'—');
  return t.agentScope+': '+(knownNames[s.scope_id||'']||agents.find(a=>a.id===s.scope_id)?.hostname||s.scope_id||'—');
 }
 function defaultForm(scope:FormState['scopeType'],orgId:string,groupsList:GroupRow[],agentsList:Agent[]):FormState{
  const orgFor=orgId||adminOrgs[0]?.id||writerOrgs[0]?.id||'';
  const gl=groupsList.filter(g=>g.org_id===orgFor),al=agentsList.filter(a=>a.org_id===orgFor);
  const scopeId=scope==='group'?(gl[0]?.id||''):scope==='agent'?(al[0]?.id||''):'';
  return {scopeType:scope,orgId:scope==='global'?'':orgFor,scopeId,kind:'time',intervalSeconds:'3600',timeOfDay:'03:00',cronExpr:'0 3 * * *',timezone:'UTC',jitter:'300',enabled:true};
 }
 function openCreate(){
  const scope:FormState['scopeType']=adminOrgs.length?'org':user.instance_admin?'global':writerOrgs.length?'agent':'org';
  setForm(defaultForm(scope,adminOrgs[0]?.id||writerOrgs[0]?.id||'',groups,agents));setTargetOffset(0);setTargetQuery('');setFormError('');setReqKey(newKey());setModal({mode:'create'});
 }
 function openEdit(s:Schedule){
  setForm({scopeType:s.scope_type,orgId:s.org_id||'',scopeId:s.scope_id||'',kind:s.kind,intervalSeconds:String(s.interval_seconds??3600),timeOfDay:s.time_of_day||'03:00',cronExpr:s.cron||'0 3 * * *',timezone:s.timezone,jitter:String(s.jitter_seconds),enabled:s.enabled});
  setTargetOffset(0);setTargetQuery('');setFormError('');setReqKey(newKey());setModal({mode:'update',target:s});
 }
 function allowedScopes():{value:FormState['scopeType'];label:string}[]{
  const out:{value:FormState['scopeType'];label:string}[]=[];
  if(user.instance_admin)out.push({value:'global',label:t.global});
  if(adminOrgs.length)out.push({value:'org',label:t.orgScope});
  if(writerOrgs.length){out.push({value:'group',label:t.groupScope});out.push({value:'agent',label:t.agentScope})}
  return out;
 }
 function changeScope(scope:FormState['scopeType']){
  const scopes=allowedScopes();if(!scopes.some(x=>x.value===scope))return;
  setTargetOffset(0);setTargetQuery('');
  setForm(f=>defaultForm(scope,f.orgId,groups,agents));
 }
 function changeFormOrg(orgId:string){
  setTargetOffset(0);setTargetQuery('');
  setForm(f=>{const gl=groups.filter(g=>g.org_id===orgId),al=agents.filter(a=>a.org_id===orgId);return {...f,orgId,scopeId:f.scopeType==='group'?(gl[0]?.id||''):f.scopeType==='agent'?(al[0]?.id||''):''}});
 }
 function validateForm():string{
  if(form.scopeType!=='global'){
   if(!form.orgId)return t.chooseOrg;
   if((form.scopeType==='group'||form.scopeType==='agent')&&!form.scopeId)return t.chooseTarget;
  }
  if(form.kind==='interval'){const n=Number(form.intervalSeconds);if(!Number.isInteger(n)||n<60||n>31536000)return t.invalidInterval}
  if(form.kind==='time'&&!/^([01]\d|2[0-3]):[0-5]\d$/.test(form.timeOfDay.trim()))return t.invalidTime;
  if(form.kind==='cron'&&form.cronExpr.trim().split(/\s+/).length!==5)return t.invalidCron;
  const jitter=Number(form.jitter);if(!Number.isInteger(jitter)||jitter<0||jitter>3600)return t.invalidJitter;
  if(!form.timezone.trim())return t.invalidTimezone;
  return '';
 }
 async function submitForm(e:FormEvent){
  e.preventDefault();if(!modal||busy)return;const invalid=validateForm();if(invalid){setFormError(invalid);return}
  setBusy(true);setFormError('');
  const fields:Record<string,unknown>={kind:form.kind,timezone:form.timezone.trim(),jitter_seconds:Number(form.jitter),enabled:form.enabled};
  if(form.kind==='interval')fields.interval_seconds=Number(form.intervalSeconds);
  if(form.kind==='time')fields.time_of_day=form.timeOfDay.trim();
  if(form.kind==='cron')fields.cron_expr=form.cronExpr.trim();
  try{
   if(modal.mode==='create'){
    const body:Record<string,unknown>={scope_type:form.scopeType,...fields,request_key:reqKey};
    if(form.scopeType!=='global')body.org_id=form.orgId;
    if(form.scopeType==='group'||form.scopeType==='agent')body.scope_id=form.scopeId;
    await api<Schedule>('/agents/schedules',body);setNotice(t.scheduleSaved);
   }else if(modal.target){
    await api<Schedule>('/agents/schedules/'+modal.target.id+'/write',{action:'update',version:modal.target.version,fields,request_key:reqKey});setNotice(t.scheduleSaved);
   }
   setModal(null);setRefresh(x=>x+1);
  }catch(err){if(errCode(err)==='unauthenticated'){onSessionLost();return}setFormError(errText(err,lang))}finally{setBusy(false)}
 }
 async function confirmDelete(e:FormEvent){
  e.preventDefault();if(!deleteTarget||deleteBusy)return;setDeleteBusy(true);setDeleteError(null);
  try{await api('/agents/schedules/'+deleteTarget.id+'/write',{action:'delete',version:deleteTarget.version,fields:{},request_key:newKey()});setDeleteTarget(null);setNotice(t.scheduleDeleted);setRefresh(x=>x+1)}
  catch(err){if(errCode(err)==='unauthenticated'){onSessionLost();return}setDeleteError(err)}finally{setDeleteBusy(false)}
 }
 const scopes=allowedScopes();
 const previewOption=previewId&&!previewAgents.some(a=>a.id===previewId)?{id:previewId,label:knownNames[previewId]||previewId}:null;
 return <div className="agents-page">
  <div className="agent-page-head"><h1>{t.title}</h1>{canCreate&&<button id="agent-schedule-create" className="primary" onClick={openCreate}>{t.create}</button>}</div>
  <div className="agent-filters" role="search" aria-label={t.title}>
   <OrgFilter id="agent-schedule-f-org" orgs={orgs} value={org} lang={lang} onChange={v=>{setOrg(v);setOffset(0)}}/>
   <label className="agent-field"><span>{t.scope}</span><select id="agent-schedule-f-scope" value={scopeFilter} onChange={e=>{setScopeFilter(e.target.value);setOffset(0)}}>
    <option value="">{t.all}</option><option value="global">{t.global}</option><option value="org">{t.orgScope}</option><option value="group">{t.groupScope}</option><option value="agent">{t.agentScope}</option></select></label>
   <label className="agent-field agent-query"><span>{t.effectiveFor}</span><select id="agent-schedule-preview" value={previewId} onChange={e=>setPreviewId(e.target.value)} disabled={previewLoading}>
    {previewOption&&<option value={previewOption.id}>{previewOption.label}</option>}
    {!previewAgents.length&&!previewOption&&<option value="">{t.noAgents}</option>}{previewAgents.map(a=><option key={a.id} value={a.id}>{a.hostname} · {a.org_name}</option>)}</select></label>
   <div className="agent-field"><span>{t.page}</span><div className="agent-pager"><button type="button" id="agent-schedule-preview-prev" disabled={!previewOffset||previewLoading} onClick={()=>setPreviewOffset(x=>Math.max(0,x-100))}>{t.prev}</button><button type="button" id="agent-schedule-preview-next" disabled={previewLoading||previewAgents.length<100} onClick={()=>setPreviewOffset(x=>x+100)}>{t.next}</button></div></div>
  </div>
  <p className="agent-hint">{t.precedence}</p>
  {notice&&<p className="notice" role="status" id="agent-schedule-notice">{notice}</p>}
  {error?<div className="agent-state" role="alert"><p className="error">{errText(error,lang)}</p><button onClick={()=>setRefresh(x=>x+1)}>{t.retry}</button></div>
   :loading&&!rows.length?<div className="agent-state" role="status">{t.loading}</div>
   :!rows.length?<div className="agent-state agent-empty"><h2>{t.empty}</h2></div>
   :<div className="panel agent-table-wrap"><table className="agent-table" aria-label={t.title}><thead><tr>
    <th scope="col">{t.scope}</th><th scope="col">{t.kind}</th><th scope="col">{t.summary}</th><th scope="col">{t.timezone}</th><th scope="col">{t.jitter}</th><th scope="col">{t.enabled}</th><th scope="col">{t.version}</th><th scope="col"/></tr></thead>
    <tbody>{rows.map(s=><tr key={s.id} data-schedule-id={s.id}>
     <td>{scopeName(s)}</td><td>{t[s.kind]}</td><td>{scheduleSummary(s,lang)}</td><td>{s.timezone}</td><td>{s.jitter_seconds}</td>
     <td><Pill state={s.enabled?'online':'offline'} label={s.enabled?t.enabled:t.disabled}/></td><td>{s.version}</td>
     <td className="agent-cell-actions">{canWrite(s)&&<div className="agent-row-actions"><button className="secondary" data-schedule-edit={s.id} onClick={()=>openEdit(s)}>{t.edit}</button><button className="danger secondary" data-schedule-delete={s.id} onClick={()=>{setDeleteTarget(s);setDeleteError(null)}}>{t.delete}</button></div>}</td>
    </tr>)}</tbody></table></div>}
  <div className="agent-pager"><button disabled={!offset||loading} onClick={()=>setOffset(x=>Math.max(0,x-100))}>{t.prev}</button><button disabled={rows.length<100||loading} onClick={()=>setOffset(x=>x+100)}>{t.next}</button></div>
  <section className="panel padded">
   <h2>{t.effective}{preview?': '+preview.hostname:''}</h2>
   {previewListError?<p className="error" role="alert">{t.previewError}</p>:previewError?<p className="error" role="alert">{errText(previewError,lang)}</p>:!previewId?<p className="muted">{t.noAgents}</p>:!preview?<p className="muted" role="status">{t.loading}</p>:preview.effective_schedule?<><p><strong>{scopeName({...preview.effective_schedule,org_id:preview.effective_schedule.org_id||preview.org_id} as Schedule)}</strong> · <Pill state={preview.effective_schedule.enabled?'online':'offline'} label={preview.effective_schedule.enabled?t.enabled:t.disabled}/></p><p>{scheduleSummary(preview.effective_schedule,lang)}</p></>:<p className="muted">{t.noSchedule}</p>}
  </section>
  <Modal open={!!modal} title={modal?.mode==='update'?t.editTitle:t.createTitle} onClose={()=>{if(!busy)setModal(null)}} busy={busy}>
   {modal&&<form onSubmit={submitForm}>
    <label>{t.scope}<select id="agent-schedule-scope" disabled={modal.mode==='update'} value={form.scopeType} onChange={e=>changeScope(e.target.value as FormState['scopeType'])}>
     {scopes.map(s=><option key={s.value} value={s.value}>{s.label}</option>)}</select></label>
    {form.scopeType!=='global'&&<label>{t.org}<select id="agent-schedule-org" required disabled={modal.mode==='update'} value={form.orgId} onChange={e=>changeFormOrg(e.target.value)}>
     {!form.orgId&&<option value="">{t.chooseOrg}</option>}{(form.scopeType==='org'?adminOrgs:writerOrgs).map(o=><option key={o.id} value={o.id}>{o.name}</option>)}</select></label>}
    {form.scopeType==='group'&&<label>{t.groupTarget}<select id="agent-schedule-target" value={form.scopeId} disabled={targetLoading} onChange={e=>setForm(f=>({...f,scopeId:e.target.value}))}>
     {form.scopeId&&!targetRows.some(x=>x.id===form.scopeId)&&<option value={form.scopeId}>{knownNames[form.scopeId]||form.scopeId}</option>}
     {!targetRows.length&&!form.scopeId&&<option value="">{t.chooseTarget}</option>}{targetRows.map(g=><option key={g.id} value={g.id}>{g.label}</option>)}</select></label>}
    {form.scopeType==='agent'&&<label>{t.agentTarget}<select id="agent-schedule-target" value={form.scopeId} disabled={targetLoading} onChange={e=>setForm(f=>({...f,scopeId:e.target.value}))}>
     {form.scopeId&&!targetRows.some(x=>x.id===form.scopeId)&&<option value={form.scopeId}>{knownNames[form.scopeId]||form.scopeId}</option>}
     {!targetRows.length&&!form.scopeId&&<option value="">{t.chooseTarget}</option>}{targetRows.map(a=><option key={a.id} value={a.id}>{a.label}</option>)}</select></label>}
    {(form.scopeType==='group'||form.scopeType==='agent')&&<div className="agent-target-pager">
     {form.scopeType==='agent'&&<label>{t.search}<input id="agent-schedule-target-q" type="search" maxLength={255} value={targetQuery} disabled={targetLoading} onChange={e=>{setTargetQuery(e.target.value);setTargetOffset(0)}}/></label>}
     <div className="agent-pager"><button type="button" id="agent-schedule-target-prev" disabled={!targetOffset||targetLoading} onClick={()=>setTargetOffset(x=>Math.max(0,x-100))}>{t.prev}</button><button type="button" id="agent-schedule-target-next" disabled={targetLoading||targetRows.length<100} onClick={()=>setTargetOffset(x=>x+100)}>{t.next}</button></div>
     {!!targetError&&<p className="error" role="alert">{t.targetError}</p>}
    </div>}
    <label>{t.kind}<select id="agent-schedule-kind" value={form.kind} onChange={e=>setForm(f=>({...f,kind:e.target.value as FormState['kind']}))}>
     <option value="interval">{t.interval}</option><option value="time">{t.time}</option><option value="cron">{t.cron}</option></select></label>
    {form.kind==='interval'&&<label>{t.intervalSeconds}<input id="agent-schedule-interval" type="number" min={60} max={31536000} step={1} required value={form.intervalSeconds} onChange={e=>setForm(f=>({...f,intervalSeconds:e.target.value}))}/></label>}
    {form.kind==='time'&&<label>{t.timeOfDay}<input id="agent-schedule-time" type="time" required value={form.timeOfDay} onChange={e=>setForm(f=>({...f,timeOfDay:e.target.value}))}/></label>}
    {form.kind==='cron'&&<label>{t.cronExpr}<input id="agent-schedule-cron" required placeholder="0 3 * * *" value={form.cronExpr} onChange={e=>setForm(f=>({...f,cronExpr:e.target.value}))}/></label>}
    <label>{t.timezone}<input id="agent-schedule-timezone" required maxLength={64} value={form.timezone} onChange={e=>setForm(f=>({...f,timezone:e.target.value}))}/></label>
    <label>{t.jitter}<input id="agent-schedule-jitter" type="number" min={0} max={3600} step={1} required value={form.jitter} onChange={e=>setForm(f=>({...f,jitter:e.target.value}))}/></label>
    <label className="agent-check"><input id="agent-schedule-enabled" type="checkbox" checked={form.enabled} onChange={e=>setForm(f=>({...f,enabled:e.target.checked}))}/><span>{t.enabled}</span></label>
    {formError&&<p className="error" role="alert">{formError}</p>}
    <div className="dialog-actions"><button type="button" disabled={busy} onClick={()=>setModal(null)}>{t.cancel}</button><button type="submit" className="primary" disabled={busy}>{busy?t.loading:t.save}</button></div>
   </form>}
  </Modal>
  <Modal open={!!deleteTarget} title={t.confirmTitle} onClose={()=>{if(!deleteBusy)setDeleteTarget(null)}} busy={deleteBusy}>
   {deleteTarget&&<form onSubmit={confirmDelete}><p><strong>{scopeName(deleteTarget)}</strong></p><p>{t.confirmDelete}</p>{!!deleteError&&<p className="error" role="alert">{errText(deleteError,lang)}</p>}<div className="dialog-actions"><button type="button" disabled={deleteBusy} onClick={()=>setDeleteTarget(null)}>{t.cancel}</button><button type="submit" className="danger primary" disabled={deleteBusy}>{t.delete}</button></div></form>}
  </Modal>
 </div>;
}
