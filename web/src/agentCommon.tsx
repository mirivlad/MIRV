import {useEffect,useRef} from 'react';
import type {ReactNode} from 'react';
import type {Lang} from './i18n';

export type Api=<T>(path:string,body?:object)=>Promise<T>;
export type Org={id:string;name:string;role:string};
export type User={id:string;username:string;display_name:string;instance_admin:boolean};

export type Agent={id:string;org_id:string;org_name:string;hostname:string;os:string;arch:string;agent_version:string;
 collector_version:string;capabilities:string[];config_revision:number;last_seen_at:string|null;enrolled_at:string;
 archived_at:string|null;revoked_at:string|null;version:number;created_at:string;updated_at:string;
 status:'online'|'degraded'|'offline'|'never_seen';group:{id:string;name:string}|null;last_inventory_at:string|null;
 next_inventory_at:string|null;active_request_count:number;role?:string;effective_schedule?:Schedule|null;
 active_requests?:RequestRow[];latest_snapshot?:SnapshotSummary|null;versions?:{version:string;collector_version:string;at:string}[]};

export type Schedule={id:string;scope_type:'global'|'org'|'group'|'agent';scope_id:string|null;org_id?:string|null;
 kind:'interval'|'time'|'cron';interval_seconds:number|null;time_of_day:string|null;cron:string|null;timezone:string;
 jitter_seconds:number;enabled:boolean;version?:number;created_at?:string;updated_at?:string};

export type RequestEvent={id:string;from_state:string|null;to_state:string;actor_type:string;actor_id:string|null;
 details:Record<string,unknown>;occurred_at:string};
export type RequestRow={id:string;request_id:string;org_id:string;agent_id:string;
 kind:'inventory'|'config'|'diagnostics'|'update';reason:string;payload:Record<string,unknown>;
 state:'pending'|'running'|'succeeded'|'failed'|'canceled';requested_by:string|null;batch_id:string|null;
 schedule_id:string|null;scheduled_for:string|null;result:Record<string,unknown>|null;error_code:string|null;
 error_message:string|null;created_at:string;updated_at:string;version:number;events?:RequestEvent[]};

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

export type Policy={org_id:string;auto_create_unrecorded:boolean;retention_days:number;version:number;
 updated_by:string|null;updated_at:string|null;role?:string};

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
 request_unavailable:['Запрос недоступен','Request unavailable'],
 result_conflict:['Конфликт результата запроса','Request result conflict']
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
