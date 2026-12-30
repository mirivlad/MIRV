import {useEffect,useRef,useState} from 'react';
import type {ReactNode} from 'react';
import type {Lang} from './i18n';

export type Api=<T>(path:string,body?:object)=>Promise<T>;
export type Org={id:string;name:string;role:string};
export type User={id:string;username:string;display_name:string;instance_admin:boolean};

export type Agent={id:string;org_id:string;org_name:string;hostname:string;os:string;arch:string;agent_version:string;
 collector_version:string;capabilities:string[];config_revision:number;last_seen_at:string|null;enrolled_at:string;
 archived_at:string|null;revoked_at:string|null;version:number;created_at:string;updated_at:string;
 status:'online'|'degraded'|'offline'|'never_seen';group:{id:string;name:string}|null;last_inventory_at:string|null;
 next_inventory_at:string|null;active_request_count:number;latest_inventory_state?:string|null;
 latest_inventory_error_code?:string|null;latest_inventory_request_at?:string|null;role?:string;effective_schedule?:Schedule|null;
 active_requests?:RequestRow[];latest_inventory_request?:RequestRow|null;
 latest_successful_inventory_request?:RequestRow|null;
 latest_inventory_linked_assets?:{id:string;name:string}[];
 latest_inventory_discovered?:{id:string;entity_kind:string;match_state:string;hostname:string;component?:string;label:string}[];
 latest_snapshot?:SnapshotSummary|null;versions?:{version:string;collector_version:string;at:string}[]};

export type Schedule={id:string;scope_type:'global'|'org'|'group'|'agent';scope_id:string|null;org_id?:string|null;
 kind:'interval'|'time'|'cron';interval_seconds:number|null;time_of_day:string|null;cron:string|null;timezone:string;
 jitter_seconds:number;enabled:boolean;version?:number;created_at?:string;updated_at?:string};

export type RequestEvent={id:string;from_state:string|null;to_state:string;actor_type:string;actor_id:string|null;
 details:Record<string,unknown>;occurred_at:string};
export type RequestRow={id:string;request_id:string;org_id:string;agent_id:string;
 kind:'inventory'|'config'|'diagnostics'|'update';reason:string;payload:Record<string,unknown>;
 state:'pending'|'running'|'succeeded'|'failed'|'canceled';requested_by:string|null;batch_id:string|null;
 schedule_id:string|null;scheduled_for:string|null;result:Record<string,unknown>|null;error_code:string|null;
 error_message:string|null;created_at:string;updated_at:string;version:number;events?:RequestEvent[];
 snapshot_id?:string|null;snapshot_sample_id?:string|null;result_sample_id?:string|null;result_linked?:boolean;
 snapshot_received_at?:string|null;snapshot_collected_at?:string|null;
 request_kind?:string;request_reason?:string;request_state?:string};

export type PendingEnrollment={id:string;hostname:string;os:string;arch:string;agent_version:string;
 capabilities:string[];identity_fingerprint:string;status:string;created_at:string;updated_at:string;last_request_at:string};

export type KeyRow={id:string;scope:'instance'|'org';key_kind:string;org_id:string|null;label:string;
 binding_department_id:string|null;binding_department_name:string|null;binding_location_id:string|null;
 binding_location_name:string|null;expires_at:string|null;max_uses:number|null;used_count:number;
 last_used_at:string|null;revoked_at:string|null;created_by:string|null;created_at:string};

export type CreatedKey={id:string;label:string;scope:'instance'|'org';org_id:string|null;secret:string;
 install_commands:Record<string,string>};

export type SnapshotSummary={id:string;sample_id:string;source:'agent'|'offline';collected_at:string;
 received_at:string;agent_version:string;collector_version:string;bytes:number;payload_bytes:number;
 summary:Record<string,unknown>;warnings:unknown[];errors:unknown[];content_sha256:string;retention_until:string;
 imported_by:string|null};
export type SnapshotDetail=SnapshotSummary&{snapshot_id:string;payload:Record<string,unknown>};

export type GroupRow={id:string;org_id:string;name:string;description:string;version:number;
 archived_at:string|null;members:{agent_id:string;hostname:string;os:string;arch:string;status:string}[]};

export const isWriter=(o:Org|undefined)=>!!o&&['owner','admin','editor'].includes(o.role);
export const isAdmin=(o:Org|undefined)=>!!o&&['owner','admin'].includes(o.role);
export const orgById=(orgs:Org[],id:string|null|undefined)=>orgs.find(o=>o.id===id);

export function newKey():string{return crypto.randomUUID()}

export function fmtDate(v:string|null|undefined,lang:Lang):string{
 if(!v)return '—';
 const d=new Date(v);
 if(Number.isNaN(d.getTime()))return v;
 return new Intl.DateTimeFormat(lang==='ru'?'ru-RU':'en-GB',{dateStyle:'short',timeStyle:'short'}).format(d);
}

const errors:Record<string,[string,string]>={
 forbidden:['Недостаточно прав','Insufficient permissions'],
 not_found:['Запись недоступна','Record unavailable'],
 invalid_input:['Проверьте введённые данные','Check your input'],
 invalid_parent:['Выбранная запись справочника недоступна в этой организации','The selected directory record is unavailable in this organization'],
 duplicate_inventory_number:['Инвентарный номер уже используется в этой организации','Inventory number is already used in this organization'],
 duplicate_serial_number:['Серийный номер уже используется в этой организации для этого типа и производителя','Serial number is already used in this organization for this type and manufacturer'],
 request_key_conflict:['Конфликт повторного запроса','Request conflict'],
 revision_conflict:['Данные изменились. Обновите и повторите.','Data changed. Refresh and retry.'],
 lifecycle_conflict:['Операция недоступна в текущем состоянии','Operation unavailable in the current state'],
 snapshot_conflict:['Снимок с этим sample_id уже импортирован с другим содержимым','Snapshot with this sample_id already exists with different content'],
 invalid_snapshot:['Снимок не соответствует схеме v1','Snapshot does not match schema v1'],
 invalid_diagnostics:['Некорректные данные диагностики','Invalid diagnostics data'],
 payload_too_large:['Слишком большой запрос','Request is too large'],
 organization_archived:['Организация в архиве','Organization is archived'],
 rate_limited:['Слишком много запросов. Повторите позже.','Too many requests. Try again later.'],
 unauthenticated:['Сессия завершена. Войдите снова.','Session ended. Sign in again.'],
 unavailable:['Сервис недоступен','Service unavailable'],
 invalid_registration_key:['Ключ регистрации недействителен','Registration key is invalid'],
 invalid_enrollment_signature:['Не удалось подтвердить идентичность агента','Agent identity verification failed'],
 enrollment_rejected:['Регистрация агента отклонена администратором','Agent registration was rejected by an administrator'],
 request_unavailable:['Запрос недоступен','Request unavailable'],
 result_conflict:['Конфликт результата запроса','Request result conflict'],
 organization_required:['Для ключа экземпляра выберите организацию','Select an organization for this instance key'],
 invalid_enrollment_challenge:['Запрос регистрации устарел. Повторите попытку.','Registration request expired. Try again.'],
 download_failed:['Не удалось скачать пакет','Could not download the package']
};
export function errCode(e:unknown):string{
 return e&&typeof e==='object'&&'message' in e?String((e as {message?:unknown}).message||'unavailable'):'unavailable';
}
export function errText(e:unknown,lang:Lang):string{
 const m=errors[errCode(e)];
 return m?m[lang==='ru'?0:1]:(lang==='ru'?'Операция не выполнена':'Operation failed');
}

export function Pill({state,label}:{state:string;label:string}){
 return <span className="agent-pill" data-state={state}>{label}</span>;
}

export function OrgFilter({id,orgs,value,onChange,lang}:{id?:string;orgs:Org[];value:string;onChange:(v:string)=>void;lang:Lang}){
 return <label className="local-org-filter"><span>{lang==='ru'?'Организация':'Organization'}</span><select id={id} value={value} onChange={e=>onChange(e.target.value)}><option value="">{lang==='ru'?'Все доступные организации':'All accessible organizations'}</option>{orgs.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}</select></label>;
}

export function Modal({open,title,onClose,busy,children}:{open:boolean;title:string;onClose:()=>void;busy:boolean;children:ReactNode}){
 const ref=useRef<HTMLDialogElement>(null);
 useEffect(()=>{const d=ref.current;if(!d)return;if(open){if(!d.open)d.showModal()}else if(d.open)d.close()},[open]);
 return <dialog ref={ref} aria-label={title} onCancel={e=>{e.preventDefault();if(!busy)onClose()}}><div className="agent-modal"><h2>{title}</h2>{children}</div></dialog>;
}

type DirectoryRow={id:string;name:string;code:string};
export function DirectoryPicker({id,api,org,kind,value,label,lang,disabled,onChange}:{
 id:string;api:Api;org:string;kind:'staff'|'department'|'location';value:string;label:string;lang:Lang;disabled?:boolean;onChange:(v:string)=>void;
}){
 const ru=lang==='ru';
 const [rows,setRows]=useState<DirectoryRow[]>([]),[query,setQuery]=useState(''),[applied,setApplied]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 useEffect(()=>{
  if(!org){setRows([]);setError(null);return}
  let alive=true;setBusy(true);setError(null);
  const p=new URLSearchParams({org,kind,q:applied,offset:'0'});
  api<DirectoryRow[]>('/directory?'+p.toString()).then(list=>{if(alive){setRows(list);setBusy(false)}})
   .catch(e=>{if(alive){setBusy(false);setError(e)}});
  return()=>{alive=false};
 },[api,org,kind,applied]);
 const missing=!!value&&!rows.some(r=>r.id===value);
 return <div className="agent-directory-picker">
  <label className="agent-field" htmlFor={id}><span>{label}</span>
   <select id={id} value={value} disabled={disabled||busy||!org} onChange={e=>onChange(e.target.value)}>
    <option value="">{ru?'— Не выбрано —':'— Not selected —'}</option>
    {missing&&<option value={value}>{ru?'Текущее значение':'Current value'} · {value.slice(0,8)}</option>}
    {rows.map(r=><option key={r.id} value={r.id}>{r.name}{r.code?' · '+r.code:''}</option>)}
   </select>
  </label>
  {error?<small className="error" role="alert">{errText(error,lang)}</small>:<details className="agent-dir-search"><summary>{ru?'Найти в справочнике':'Search directory'}</summary>
   <div className="agent-inline-form"><input value={query} maxLength={255} disabled={!org||disabled} aria-label={(ru?'Поиск: ':'Search: ')+label} onChange={e=>setQuery(e.target.value)} onKeyDown={e=>{if(e.key==='Enter'){e.preventDefault();setApplied(query.trim())}}}/>
    <button type="button" disabled={!org||disabled||busy} onClick={()=>setApplied(query.trim())}>{ru?'Найти':'Find'}</button>
    {busy&&<small className="muted" role="status">{ru?'Загрузка…':'Loading…'}</small>}
   </div>
  </details>}
 </div>;
}

export function fmtBytes(value:number|null|undefined):string{
 if(value==null||!Number.isFinite(value)||value<=0)return '—';
 const units=['Б','КБ','МБ','ГБ','ТБ'];let v=value,i=0;
 while(v>=1024&&i<units.length-1){v/=1024;i++}
 return (i===0?String(Math.round(v)):v.toLocaleString(undefined,{maximumFractionDigits:1}))+' '+units[i];
}

export function downloadJSON(name:string,data:unknown){
 const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json'});
 const url=URL.createObjectURL(blob),a=document.createElement('a');
 a.href=url;a.download=name;document.body.appendChild(a);a.click();a.remove();
 setTimeout(()=>URL.revokeObjectURL(url),0);
}

export function scheduleSummary(s:Schedule,lang:Lang):string{
 const ru=lang==='ru';
 if(s.kind==='interval')return (ru?'Интервал: ':'Interval: ')+(s.interval_seconds??0)+(ru?' сек':' sec');
 if(s.kind==='time')return (ru?'Время: ':'Time: ')+(s.time_of_day||'—')+' · '+s.timezone;
 return 'CRON: '+(s.cron||'—')+' · '+s.timezone;
}

const kindLabels:{[key:string]:[string,string]}={inventory:['Инвентаризация','Inventory'],config:['Конфигурация','Configuration'],diagnostics:['Диагностика','Diagnostics'],update:['Обновление','Update']};
const stateLabels:{[key:string]:[string,string]}={pending:['Ожидает','Pending'],running:['Выполняется','Running'],succeeded:['Выполнена','Succeeded'],failed:['Ошибка','Failed'],canceled:['Отменена','Canceled']};
const reasonLabels:{[key:string]:[string,string]}={manual:['Ручной запуск','Manual run'],bulk:['Массовый запуск','Bulk run'],schedule:['Расписание','Schedule'],enroll:['Регистрация','Enrollment']};
const errorLabels:{[key:string]:[string,string]}={
 collection_failed:['Не удалось собрать данные на устройстве','Collection failed on the device'],
 snapshot_rejected:['Сервер отклонил снимок','The server rejected the snapshot'],
 delivery_pending:['Снимок ожидает повторной доставки','Snapshot delivery is pending retry'],
 last_collection_failed:['Не удалось сохранить время сбора','Could not save collection time'],
 snapshot_store_failed:['Не удалось сохранить снимок локально','Could not store the snapshot locally'],
 invalid_request:['Некорректный запрос','Invalid request'],
 authentication_failed:['Ошибка аутентификации агента','Agent authentication failed'],
 diagnostics_failed:['Не удалось выполнить диагностику','Diagnostics failed'],
 update_unavailable:['Обновление недоступно','Update unavailable'],
 update_failed:['Не удалось выполнить обновление','Update failed'],
 invalid_update:['Некорректный запрос обновления','Invalid update request'],
 unsupported_request:['Запрос не поддерживается агентом','Request is not supported by the agent'],
 result_too_large:['Результат запроса слишком большой','Request result is too large'],
 request_failed:['Не удалось выполнить запрос','Request failed']
};
export function requestKindLabel(kind:string|undefined|null,lang:Lang):string{
 const m=kindLabels[kind||'']; return m?m[lang==='ru'?0:1]:(lang==='ru'?'Запрос':'Request');
}
export function requestStateLabel(state:string|undefined|null,lang:Lang):string{
 const m=stateLabels[state||'']; return m?m[lang==='ru'?0:1]:(state||'—');
}
export function requestReasonLabel(reason:string|undefined|null,lang:Lang):string{
 const m=reasonLabels[reason||'']; return m?m[lang==='ru'?0:1]:(reason||'—');
}
export function requestErrorText(code:string|undefined|null,message:string|undefined|null,lang:Lang):string{
 const m=errorLabels[code||'']; const base=m?m[lang==='ru'?0:1]:(lang==='ru'?'Не удалось выполнить запрос':'Request failed');
 const clean=(message||'').trim();
 return clean && clean!=='snapshot rejected' && clean!==code ? base+' · '+clean : base;
}
export function actorLabel(actor:string|undefined|null,lang:Lang):string{
 const m:{[key:string]:[string,string]}={user:['Пользователь','User'],agent:['Агент','Agent'],system:['Система','System'],mcp:['MCP','MCP']};
 const v=m[actor||'']; return v?v[lang==='ru'?0:1]:(lang==='ru'?'Система':'System');
}
export type AgentEventLike={kind:string;action?:string;to_state?:string;from_state?:string|null;request_kind?:string;request_reason?:string;request_state?:string;error_code?:string|null;details?:Record<string,unknown>;occurred_at:string};
export function agentEventText(item:AgentEventLike,lang:Lang):string{
 const ru=lang==='ru';
 const details=item.details||{};
 const errorCode=(typeof details.error_code==='string'&&details.error_code)||item.error_code||'';
 if(item.kind==='request'){
  const kind=requestKindLabel(item.request_kind,lang);
  const from=item.from_state?requestStateLabel(item.from_state,lang):(ru?'создан':'created');
  const to=requestStateLabel(item.to_state||item.action,lang);
  const error=errorCode?': '+requestErrorText(errorCode,'',lang):'';
  return kind+': '+from+' → '+to+error;
 }
 if(item.kind==='snapshot'){
  const sample=typeof details.sample_id==='string'?details.sample_id.slice(0,8):'';
  return (ru?'Получен снимок':'Snapshot received')+(sample?' · '+sample:'');
 }
 const action=item.action||'';
 if(action==='agent.enrolled')return ru?'Агент зарегистрирован':'Agent enrolled';
 if(action==='agent.enrollment.approve')return ru?'Регистрация ожидающего агента одобрена':'Pending agent registration approved';
 if(action==='agent.enrollment.reject')return ru?'Регистрация ожидающего агента отклонена':'Pending agent registration rejected';
 if(action==='agent.request.canceled')return ru?'Запрос агента отменён':'Agent request canceled';
 if(action.startsWith('request.result.')){
  const result=action.slice('request.result.'.length);
  const kind=typeof details.kind==='string'?requestKindLabel(details.kind,lang):(ru?'Запрос':'Request');
  if(result==='succeeded')return kind+': '+(ru?'выполнен':'succeeded');
  if(result==='failed')return kind+': '+(ru?'ошибка':'failed')+(errorCode?' · '+requestErrorText(errorCode,'',lang):'');
  if(result==='canceled')return kind+': '+(ru?'отменён':'canceled');
  return kind+': '+requestStateLabel(result,lang);
 }
 if(action==='snapshot.received')return ru?'Снимок принят сервером':'Snapshot accepted by the server';
 if(action==='snapshot.duplicate')return ru?'Повторный снимок принят идемпотентно':'Duplicate snapshot accepted idempotently';
 if(action==='agent.discovered.auto_create')return ru?'Создана карточка для обнаруженного устройства':'Card created for discovered device';
 if(action==='agent.discrepancy.detected')return ru?'Обнаружено расхождение инвентаризации':'Inventory discrepancy detected';
 if(action==='agent.credential.rotate')return ru?'Credentials агента обновлены':'Agent credentials rotated';
 if(action==='agent.revoke')return ru?'Агент отозван':'Agent revoked';
 if(action==='agent.archive')return ru?'Агент архивирован':'Agent archived';
 if(action==='agent.restore')return ru?'Агент восстановлен из архива':'Agent restored';
 return ru?'Событие агента':'Agent event';
}
