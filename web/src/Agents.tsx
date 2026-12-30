import {useEffect,useRef,useState} from 'react';
import type {FormEvent} from 'react';
import type {Lang} from './i18n';
import {actorLabel,agentEventText,downloadJSON,errCode,errText,fmtDate,isAdmin,isWriter,Modal,newKey,orgById,OrgFilter,Pill,requestErrorText,requestKindLabel,requestReasonLabel,requestStateLabel,scheduleSummary} from './agentCommon';
import type {Agent,Api,CreatedKey,GroupRow,Org,PendingEnrollment,RequestRow,SnapshotDetail,SnapshotSummary,User} from './agentCommon';
import './agent.css';

const labels={
 ru:{title:'Агенты',org:'Организация',status:'Статус связи',os:'ОС',group:'Группа',search:'Поиск по имени, ОС, версии',
 all:'Все',online:'В сети',degraded:'Нестабильно',offline:'Не в сети',never_seen:'Не выходил на связь',
 host:'Хост',version:'Версия',lastSeen:'Последняя связь',lastInventory:'Последняя инвентаризация',requests:'Активные запросы',
 open:'Открыть',empty:'Агентов пока нет',emptyHint:'Установите агента с ключом регистрации или импортируйте offline JSON.',
 loading:'Загрузка…',retry:'Повторить',refresh:'Обновить',prev:'Назад',next:'Далее',orgFilter:'Все доступные организации',
 pendingTitle:'Ожидают одобрения',pendingHint:'Новые агенты без ключа регистрации. Выберите организацию и одобрите либо отклоните регистрацию.',
 pendingHost:'Хост',pendingOrg:'Организация',pendingVersion:'Версия',pendingSeen:'Последний запрос',pendingApprove:'Одобрить',pendingReject:'Отклонить',
 pendingApproved:'Агент одобрен и добавлен в организацию',pendingRejected:'Регистрация отклонена',pendingEmpty:'Ожидающих регистраций нет',
 pendingRejectTitle:'Отклонить регистрацию',pendingRejectConfirm:'Отклонить регистрацию агента? Повторные запросы с этой идентичностью будут заблокированы.',
 pendingNoOrg:'Нет доступных организаций для одобрения',inventoryFailed:'Ошибка инвентаризации',inventoryPending:'Инвентаризация ожидает',inventoryRunning:'Инвентаризация выполняется'},
 en:{title:'Agents',org:'Organization',status:'Connection status',os:'OS',group:'Group',search:'Search host, OS, version',
 all:'All',online:'Online',degraded:'Degraded',offline:'Offline',never_seen:'Never seen',
 host:'Host',version:'Version',lastSeen:'Last seen',lastInventory:'Last inventory',requests:'Active requests',
 open:'Open',empty:'No agents yet',emptyHint:'Install an agent with a registration key or import offline JSON.',
 loading:'Loading…',retry:'Retry',refresh:'Refresh',prev:'Previous',next:'Next',orgFilter:'All accessible organizations',
 pendingTitle:'Pending approval',pendingHint:'Agents registered without a key. Choose an organization and approve or reject the registration.',
 pendingHost:'Host',pendingOrg:'Organization',pendingVersion:'Version',pendingSeen:'Last request',pendingApprove:'Approve',pendingReject:'Reject',
 pendingApproved:'Agent approved and added to the organization',pendingRejected:'Registration rejected',pendingEmpty:'No pending registrations',
 pendingRejectTitle:'Reject registration',pendingRejectConfirm:'Reject this agent registration? Repeated requests with this identity will be blocked.',
 pendingNoOrg:'No organizations available for approval',inventoryFailed:'Inventory failed',inventoryPending:'Inventory pending',inventoryRunning:'Inventory running'}
};

export function AgentsList({api,orgs,user,lang,onSessionLost,onOpenAgent}:{api:Api;orgs:Org[];user:User;lang:Lang;onSessionLost:()=>void;onOpenAgent:(id:string)=>void}){
 const t=labels[lang];
 const [org,setOrg]=useState(''),[status,setStatus]=useState(''),[os,setOs]=useState(''),[group,setGroup]=useState(''),[q,setQ]=useState('');
 const [rows,setRows]=useState<Agent[]>([]),[osOptions,setOsOptions]=useState<string[]>([]),[groups,setGroups]=useState<GroupRow[]>([]);
 const [offset,setOffset]=useState(0),[refresh,setRefresh]=useState(0),[loading,setLoading]=useState(false),[error,setError]=useState<unknown>(null);
 const [pending,setPending]=useState<PendingEnrollment[]>([]),[pendingNotice,setPendingNotice]=useState(''),[pendingError,setPendingError]=useState<unknown>(null),[pendingOrgs,setPendingOrgs]=useState<Record<string,string>>({}),[pendingBusy,setPendingBusy]=useState(''),[pendingOffset,setPendingOffset]=useState(0),[pendingLoading,setPendingLoading]=useState(false);
 const [rejectTarget,setRejectTarget]=useState<PendingEnrollment|null>(null);
 const canManagePending=user.instance_admin||orgs.some(isAdmin);
 const approvableOrgs=user.instance_admin?orgs:orgs.filter(isAdmin);
 useEffect(()=>{
  if(!canManagePending){setPending([]);setPendingLoading(false);return}
  let alive=true;setPendingError(null);setPendingLoading(true);
  api<PendingEnrollment[]>('/agents/enrollments?offset='+pendingOffset).then(list=>{
   if(!alive)return;
   setPendingLoading(false);
   if(!list.length&&pendingOffset>0){setPending([]);setPendingOffset(Math.max(0,pendingOffset-100));return}
   setPending(list);
   setPendingOrgs(prev=>{const next={...prev};for(const p of list)if(!next[p.id])next[p.id]=approvableOrgs[0]?.id||'';return next});
  }).catch(e=>{if(!alive)return;setPendingLoading(false);if(errCode(e)==='unauthenticated'){onSessionLost();return}setPendingError(e)});
  return()=>{alive=false};
 },[api,refresh,canManagePending,onSessionLost,approvableOrgs.length,pendingOffset]);
 useEffect(()=>{let alive=true;api<GroupRow[]>('/agents/groups?offset=0').then(g=>{if(alive)setGroups(g)}).catch(()=>{});return()=>{alive=false}},[refresh]);
 useEffect(()=>{
  let alive=true;setLoading(true);setError(null);
  const p=new URLSearchParams();
  if(org)p.set('org_id',org);if(status)p.set('status',status);if(os)p.set('os',os);if(group)p.set('group_id',group);
  if(q.trim())p.set('q',q.trim());p.set('offset',String(offset));
  api<Agent[]>('/agents?'+p.toString()).then(list=>{
   if(!alive)return;setRows(list);
   setOsOptions(prev=>Array.from(new Set([...prev,...list.map(a=>a.os).filter(Boolean)])).sort());
   setLoading(false);
  }).catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setError(e);setLoading(false)});
  return()=>{alive=false};
 },[api,org,status,os,group,q,offset,refresh]);
 const resetPage=()=>setOffset(0);
 const visibleOs=Array.from(new Set([...osOptions,...rows.map(a=>a.os)])).sort();
 async function approveEnrollment(p:PendingEnrollment){
  const orgId=pendingOrgs[p.id]||'';if(!orgId||pendingBusy)return;
  setPendingBusy(p.id);setPendingError(null);setPendingNotice('');
  try{
   await api('/agents/enrollments/'+p.id+'/approve',{org_id:orgId,request_key:newKey()});
   setPendingNotice(t.pendingApproved);setRefresh(x=>x+1);
  }catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setPendingError(e)}
  finally{setPendingBusy('')}
 }
 async function rejectEnrollment(){
  if(!rejectTarget||pendingBusy)return;
  setPendingBusy(rejectTarget.id);setPendingError(null);setPendingNotice('');
  try{
   await api('/agents/enrollments/'+rejectTarget.id+'/reject',{request_key:newKey()});
   setPendingNotice(t.pendingRejected);setRejectTarget(null);setRefresh(x=>x+1);
  }catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setPendingError(e)}
  finally{setPendingBusy('')}
 }
 const inventoryStateText=(a:Agent)=>{if(a.latest_inventory_state==='failed')return t.inventoryFailed;if(a.latest_inventory_state==='pending')return t.inventoryPending;if(a.latest_inventory_state==='running')return t.inventoryRunning;return ''};
 return <div className="agents-page">
  <div className="agent-page-head"><div><h1>{t.title}</h1></div><button id="agent-refresh" onClick={()=>setRefresh(x=>x+1)} disabled={loading}>{t.refresh}</button></div>
  {canManagePending&&<section className="panel padded agent-pending" id="agent-pending">
   <div className="agent-section-head"><div><h2>{t.pendingTitle}</h2><p className="muted">{t.pendingHint}</p></div></div>
   {pendingNotice&&<p className="notice" role="status">{pendingNotice}</p>}
   {!!pendingError&&<p className="error" role="alert">{errText(pendingError,lang)}</p>}
   {pendingLoading&&!pending.length?<p className="muted" role="status">{t.loading}</p>:!pending.length?<p className="muted">{t.pendingEmpty}</p>:<div className="agent-table-wrap"><table className="agent-table" aria-label={t.pendingTitle}>
    <thead><tr><th scope="col">{t.pendingHost}</th><th scope="col">{t.os}</th><th scope="col">{t.pendingVersion}</th><th scope="col">{t.pendingSeen}</th><th scope="col">{t.pendingOrg}</th><th scope="col"/></tr></thead>
    <tbody>{pending.map(p=><tr key={p.id} data-pending-id={p.id}>
     <td><strong>{p.hostname}</strong><div className="muted agent-mono">{p.identity_fingerprint.slice(0,16)}…</div></td>
     <td>{p.os} · {p.arch}</td><td>{p.agent_version}</td><td>{fmtDate(p.last_request_at||p.created_at,lang)}</td>
     <td><select aria-label={t.pendingOrg} value={pendingOrgs[p.id]||''} disabled={pendingBusy===p.id||!approvableOrgs.length} onChange={e=>setPendingOrgs(v=>({...v,[p.id]:e.target.value}))}>
      {!approvableOrgs.length&&<option value="">{t.pendingNoOrg}</option>}
      {approvableOrgs.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}</select></td>
     <td className="agent-cell-actions"><div className="agent-row-actions">
      <button className="primary" data-approve-enrollment={p.id} disabled={pendingBusy===p.id||!pendingOrgs[p.id]} onClick={()=>void approveEnrollment(p)}>{t.pendingApprove}</button>
      <button className="danger secondary" data-reject-enrollment={p.id} disabled={pendingBusy===p.id} onClick={()=>setRejectTarget(p)}>{t.pendingReject}</button>
     </div></td>
    </tr>)}</tbody></table></div>}
   {pending.length>0&&<div className="agent-pager" id="agent-pending-pager">
    <button type="button" id="agent-pending-prev" disabled={!pendingOffset||pendingLoading} onClick={()=>setPendingOffset(x=>Math.max(0,x-100))}>{t.prev}</button>
    <span className="muted">{pendingOffset+1}–{pendingOffset+pending.length}</span>
    <button type="button" id="agent-pending-next" disabled={pending.length<100||pendingLoading} onClick={()=>setPendingOffset(x=>x+100)}>{t.next}</button>
   </div>}
  </section>}
  <div className="agent-filters" role="search" aria-label={t.title}>
   <OrgFilter id="agent-f-org" orgs={orgs} value={org} lang={lang} onChange={v=>{setOrg(v);resetPage()}}/>
   <label className="agent-field"><span>{t.status}</span><select id="agent-f-status" value={status} onChange={e=>{setStatus(e.target.value);resetPage()}}>
    <option value="">{t.all}</option><option value="online">{t.online}</option><option value="degraded">{t.degraded}</option>
    <option value="offline">{t.offline}</option><option value="never_seen">{t.never_seen}</option></select></label>
   <label className="agent-field"><span>{t.os}</span><select id="agent-f-os" value={os} onChange={e=>{setOs(e.target.value);resetPage()}}>
    <option value="">{t.all}</option>{visibleOs.map(v=><option key={v} value={v}>{v}</option>)}</select></label>
   <label className="agent-field"><span>{t.group}</span><select id="agent-f-group" value={group} onChange={e=>{setGroup(e.target.value);resetPage()}}>
    <option value="">{t.all}</option>{groups.filter(g=>!org||g.org_id===org).map(g=><option key={g.id} value={g.id}>{g.name}</option>)}</select></label>
   <label className="agent-field agent-query"><span>{t.search}</span><input id="agent-f-q" type="search" maxLength={255} value={q} onChange={e=>{setQ(e.target.value);resetPage()}}/></label>
  </div>
  {error?<div className="agent-state" role="alert"><p className="error">{errText(error,lang)}</p><button id="agent-retry" onClick={()=>setRefresh(x=>x+1)}>{t.retry}</button></div>
   :loading&&!rows.length?<div className="agent-state" role="status">{t.loading}</div>
   :!rows.length?<div className="agent-state agent-empty"><h2>{t.empty}</h2><p className="muted">{t.emptyHint}</p></div>
   :<div className="panel agent-table-wrap">
    <table className="agent-table agent-desktop-table" aria-label={t.title}><thead><tr>
     <th scope="col">{t.host}</th><th scope="col">{t.org}</th><th scope="col">{t.group}</th><th scope="col">{t.status}</th>
     <th scope="col">{t.os}</th><th scope="col">{t.version}</th><th scope="col">{t.lastSeen}</th><th scope="col">{t.lastInventory}</th><th scope="col"/></tr></thead>
     <tbody>{rows.map(a=><tr key={a.id} className="agent-row" data-agent-id={a.id}>
      <td><button className="agent-link" onClick={()=>onOpenAgent(a.id)}>{a.hostname}</button>{a.archived_at&&<small className="agent-sub"> · {lang==='ru'?'архив':'archived'}</small>}{a.revoked_at&&<small className="agent-sub"> · {lang==='ru'?'отозван':'revoked'}</small>}</td>
      <td>{a.org_name}</td><td>{a.group?.name||'—'}</td>
      <td><Pill state={a.status} label={t[a.status]}/></td><td>{a.os} · {a.arch}</td><td>{a.agent_version}</td>
      <td>{fmtDate(a.last_seen_at,lang)}</td><td>{fmtDate(a.last_inventory_at,lang)}{a.latest_inventory_state==='failed'&&<div><small className="agent-sub error">{t.inventoryFailed}</small></div>}{a.latest_inventory_state==='pending'&&<div><small className="agent-sub">{t.inventoryPending}</small></div>}{a.latest_inventory_state==='running'&&<div><small className="agent-sub">{t.inventoryRunning}</small></div>}</td>
      <td className="agent-cell-actions"><button className="secondary" data-open-agent={a.id} onClick={()=>onOpenAgent(a.id)}>{t.open}</button></td>
     </tr>)}</tbody></table>
    <div className="agent-mobile-list">{rows.map(a=><article key={a.id} className="agent-mobile-card" data-agent-id={a.id}>
     <button className="agent-link" onClick={()=>onOpenAgent(a.id)}>{a.hostname}</button>
     <div className="muted">{a.org_name} · {a.group?.name||'—'}</div>
     <div className="agent-mobile-meta"><Pill state={a.status} label={t[a.status]}/><span>{a.os} · {a.agent_version}</span>{inventoryStateText(a)&&<span className={a.latest_inventory_state==='failed'?'error':''}>{inventoryStateText(a)}</span>}</div>
     <button className="secondary" onClick={()=>onOpenAgent(a.id)}>{t.open}</button>
    </article>)}</div>
   </div>}
  <div className="agent-pager"><button disabled={!offset||loading} onClick={()=>setOffset(x=>Math.max(0,x-100))}>{t.prev}</button><button disabled={rows.length<100||loading} onClick={()=>setOffset(x=>x+100)}>{t.next}</button></div>
  <Modal open={!!rejectTarget} title={t.pendingRejectTitle} onClose={()=>{if(!pendingBusy)setRejectTarget(null)}} busy={!!pendingBusy}>
   {rejectTarget&&<form onSubmit={e=>{e.preventDefault();void rejectEnrollment()}}><p><strong>{rejectTarget.hostname}</strong> · {rejectTarget.os} · {rejectTarget.arch}</p><p>{t.pendingRejectConfirm}</p><div className="dialog-actions"><button type="button" disabled={!!pendingBusy} onClick={()=>setRejectTarget(null)}>{lang==='ru'?'Отмена':'Cancel'}</button><button type="submit" className="danger primary" disabled={!!pendingBusy}>{t.pendingReject}</button></div></form>}
  </Modal>
 </div>;
}

type HistoryItem={kind:string;id:string;action?:string;to_state?:string;occurred_at:string;details?:Record<string,unknown>;request_id?:string;from_state?:string|null;object_type?:string;object_id?:string;request_kind?:string;request_reason?:string;request_state?:string;error_code?:string|null;actor_type?:string;sample_id?:string};
type Confirm={title:string;text:string;label:string;danger?:boolean;run:(key:string)=>Promise<string|void>};

const cardText={
 ru:{back:'Назад к агентам',title:'Карточка агента',notFound:'Агент не найден',loading:'Загрузка…',retry:'Повторить',refresh:'Обновить',
 details:'Сведения',status:'Статус',org:'Организация',group:'Группа',os:'ОС',arch:'Архитектура',version:'Версия агента',collector:'Версия коллектора',
 capabilities:'Возможности',enrolled:'Зарегистрирован',lastSeen:'Последняя связь',lastInventory:'Последняя инвентаризация',nextInventory:'Следующая инвентаризация',
 activeRequests:'Активные запросы',configRevision:'Ревизия конфигурации',role:'Роль',yes:'Да',no:'Нет',
 inventory:'Запустить инвентаризацию',config:'Обновить конфигурацию',diagnostics:'Диагностика',rotate:'Ротировать credentials',revoke:'Отозвать агента',
 archive:'Архивировать',restore:'Восстановить',cancelRequest:'Отменить',close:'Закрыть',cancel:'Отмена',confirm:'Подтвердить',
 rotatedSecret:'Новый секрет агента показывается один раз. Сохраните его в защищённом месте; на сервере хранится только SHA-256.',copy:'Копировать',
 requestQueued:'Запрос поставлен',configQueued:'Запрос конфигурации поставлен',diagnosticsQueued:'Запрос диагностики поставлен',
 revoked:'Агент отозван',archived:'Агент архивирован',restored:'Агент восстановлен',rotated:'Credentials ротированы',canceled:'Запрос отменён',
 confirmRotate:'Выпустить новые credentials? Старые перестанут действовать. Текущий секрет будет показан один раз.',
 confirmRevoke:'Отозвать credentials агента? Агент потеряет доступ к API; восстановление агента не вернёт старые credentials.',
 confirmArchive:'Архивировать агента? API агента будет остановлен, активные запросы отменены.',
 confirmRestore:'Восстановить агента из архива? Старые отозванные credentials не вернутся.',
 confirmCancel:'Отменить этот запрос? Агент не начнёт его выполнение.',
 schedule:'Эффективное расписание',noSchedule:'Расписание не задано',enabled:'Включено',disabled:'Отключено',inherited:'Источник',
 scope_global:'Глобальное',scope_org:'Организация',scope_group:'Группа',scope_agent:'Индивидуальное',
 snapshots:'Снимки агента',snapshotsHint:'История изменившихся состояний агента v1 за всё время его существования; просмотр не зависит от сопоставления с Inventory и привязки к активу.',
 noSnapshots:'Снимков нет',source:'Источник',source_agent:'Агент',source_offline:'Offline JSON',collected:'Собран',received:'Получен',
 bytes:'Байты',warnings:'Предупреждения',errors:'Ошибки',view:'Смотреть',download:'Скачать',sections:'Секции',json:'JSON',
 snapshotLoading:'Загрузка снимка…',snapshotDownloaded:'Снимок скачан',noData:'Нет данных',closeSnapshot:'Закрыть просмотр',
 history:'История',historyHint:'События, переходы запросов и снимки',noHistory:'История пуста',
 versions:'История версий',noVersions:'Версий пока нет',events:'События',empty:'Пусто',
 inventoryStatus:'Результат инвентаризации',latestRequest:'Последний запрос инвентаризации',noInventoryRequests:'Запросов инвентаризации ещё не было',
 inventoryStateTime:'Состояние и время',inventoryErrorReason:'Причина ошибки',openSnapshot:'Открыть снимок',linkedAsset:'Связанный актив',discoveredDevice:'Обнаруженное устройство',
 lastSuccessfulInventory:'Последняя успешная инвентаризация',connectionHint:'Связь сама по себе не означает успешную инвентаризацию.',
 requestResult:'Результат запроса',requestResultSample:'Снимок',requestResultProcessed:'Результат обработан',openAssetHint:'Перейти к активу',
 inventoryResultUnlinked:'Результат инвентаризации не связан с доступным снимком',noSuccessfulInventory:'Успешных инвентаризаций ещё не было',currentInventoryLinks:'Текущие активы и обнаруженные устройства',currentInventoryLinksHint:'По последнему сохранённому снимку агента'},
 en:{back:'Back to agents',title:'Agent card',notFound:'Agent not found',loading:'Loading…',retry:'Retry',refresh:'Refresh',
 details:'Details',status:'Status',org:'Organization',group:'Group',os:'OS',arch:'Architecture',version:'Agent version',collector:'Collector version',
 capabilities:'Capabilities',enrolled:'Enrolled',lastSeen:'Last seen',lastInventory:'Last inventory',nextInventory:'Next inventory',
 activeRequests:'Active requests',configRevision:'Config revision',role:'Role',yes:'Yes',no:'No',
 inventory:'Run inventory',config:'Refresh configuration',diagnostics:'Diagnostics',rotate:'Rotate credentials',revoke:'Revoke agent',
 archive:'Archive',restore:'Restore',cancelRequest:'Cancel',close:'Close',cancel:'Cancel',confirm:'Confirm',
 rotatedSecret:'The new agent secret is shown once. Store it securely; only SHA-256 is kept on the server.',copy:'Copy',
 requestQueued:'Request queued',configQueued:'Configuration request queued',diagnosticsQueued:'Diagnostics request queued',
 revoked:'Agent revoked',archived:'Agent archived',restored:'Agent restored',rotated:'Credentials rotated',canceled:'Request canceled',
 confirmRotate:'Issue new credentials? Old ones stop working. The new secret is shown once.',
 confirmRevoke:'Revoke the agent credentials? The agent loses API access; restoring the agent does not revive old credentials.',
 confirmArchive:'Archive this agent? Its API stops and active requests are canceled.',
 confirmRestore:'Restore this agent from the archive? Previously revoked credentials do not return.',
 confirmCancel:'Cancel this request? The agent will not start it.',
 schedule:'Effective schedule',noSchedule:'No schedule',enabled:'Enabled',disabled:'Disabled',inherited:'Source',
 scope_global:'Global',scope_org:'Organization',scope_group:'Group',scope_agent:'Individual',
 snapshots:'Agent snapshots',snapshotsHint:'History of changed agent states v1 for the lifetime of the record; viewing does not depend on Inventory matching or asset binding.',
 noSnapshots:'No snapshots',source:'Source',source_agent:'Agent',source_offline:'Offline JSON',collected:'Collected',received:'Received',
 bytes:'Bytes',warnings:'Warnings',errors:'Errors',view:'View',download:'Download',sections:'Sections',json:'JSON',
 snapshotLoading:'Loading snapshot…',snapshotDownloaded:'Snapshot downloaded',noData:'No data',closeSnapshot:'Close viewer',
 history:'History',historyHint:'Events, request transitions and snapshots',noHistory:'No history yet',
 versions:'Version history',noVersions:'No versions yet',events:'Events',empty:'Empty',
 inventoryStatus:'Inventory result',latestRequest:'Latest inventory request',noInventoryRequests:'No inventory requests yet',
 inventoryStateTime:'State and time',inventoryErrorReason:'Error reason',openSnapshot:'Open snapshot',linkedAsset:'Linked asset',discoveredDevice:'Discovered device',
 lastSuccessfulInventory:'Last successful inventory',connectionHint:'Connection alone does not mean inventory succeeded.',
 requestResult:'Request result',requestResultSample:'Snapshot',requestResultProcessed:'Result processed',openAssetHint:'Open asset',
 inventoryResultUnlinked:'The inventory result is not linked to an available snapshot',noSuccessfulInventory:'No successful inventories yet',currentInventoryLinks:'Current assets and discovered devices',currentInventoryLinksHint:'From the latest stored agent snapshot'}
};

export function AgentCard({api,orgs,lang,agentId,onBack,onSessionLost,onOpenAsset,onOpenDiscovered}:{api:Api;orgs:Org[];lang:Lang;agentId:string;onBack:()=>void;onSessionLost:()=>void;onOpenAsset?:(id:string)=>void;onOpenDiscovered?:(id:string)=>void}){
 const t=cardText[lang],ru=lang==='ru';
 const [agent,setAgent]=useState<Agent|null>(null),[loading,setLoading]=useState(true),[error,setError]=useState<unknown>(null);
 const [refresh,setRefresh]=useState(0),[notice,setNotice]=useState(''),[actionError,setActionError]=useState<unknown>(null);
 const [confirm,setConfirm]=useState<Confirm|null>(null),[modalBusy,setModalBusy]=useState(false),[modalError,setModalError]=useState<unknown>(null);
 const [confirmKey,setConfirmKey]=useState('');
 const [rotated,setRotated]=useState('');
 const [snaps,setSnaps]=useState<SnapshotSummary[]>([]),[snapsLoading,setSnapsLoading]=useState(false),[snapsError,setSnapsError]=useState<unknown>(null);
 const [snapDetail,setSnapDetail]=useState<SnapshotDetail|null>(null),[snapLoading,setSnapLoading]=useState(false),[snapError,setSnapError]=useState<unknown>(null),[snapView,setSnapView]=useState<'sections'|'json'>('sections');
 const [history,setHistory]=useState<HistoryItem[]>([]),[histLoading,setHistLoading]=useState(false),[histError,setHistError]=useState<unknown>(null);
 const org=agent?orgById(orgs,agent.org_id):undefined;
 const canWrite=isWriter(org);
 useEffect(()=>{setNotice('');setActionError(null);setRotated('');setSnapDetail(null);setSnapError(null);setModalError(null)},[agentId]);
 useEffect(()=>{
  let alive=true;setLoading(true);setError(null);
  api<Agent>('/agents/'+encodeURIComponent(agentId)).then(a=>{if(alive){setAgent(a);setLoading(false)}}).catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setError(e);setLoading(false)});
  return()=>{alive=false};
 },[api,agentId,refresh,onSessionLost]);
 useEffect(()=>{
  let alive=true;setSnapsLoading(true);setSnapsError(null);
  api<SnapshotSummary[]>('/agents/'+encodeURIComponent(agentId)+'/snapshots?offset=0').then(x=>{if(alive){setSnaps(x);setSnapsLoading(false)}}).catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setSnapsError(e);setSnapsLoading(false)});
  return()=>{alive=false};
 },[api,agentId,refresh,onSessionLost]);
 useEffect(()=>{
  let alive=true;setHistLoading(true);setHistError(null);
  api<HistoryItem[]>('/agents/'+encodeURIComponent(agentId)+'/history?offset=0').then(x=>{if(alive){setHistory(x);setHistLoading(false)}}).catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setHistError(e);setHistLoading(false)});
  return()=>{alive=false};
 },[api,agentId,refresh,onSessionLost]);
 async function createRequest(kind:'inventory'|'config'|'diagnostics'){
  if(!agent||!canWrite)return;setActionError(null);setNotice('');
  try{await api<RequestRow>('/agents/'+agent.id+'/requests',{kind,reason:'manual',payload:{},request_key:newKey()});
   setNotice(kind==='inventory'?t.requestQueued:kind==='config'?t.configQueued:t.diagnosticsQueued);setRefresh(x=>x+1);
  }catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setActionError(e)}
 }
 function openConfirm(c:Confirm){setConfirm(c);setConfirmKey(newKey());setModalError(null);setActionError(null);setNotice('')}
 async function runConfirm(e:FormEvent){
  e.preventDefault();if(!confirm||modalBusy)return;setModalBusy(true);setModalError(null);
  try{const msg=await confirm.run(confirmKey);if(msg)setNotice(msg);setConfirm(null);setRefresh(x=>x+1);}
  catch(err){if(errCode(err)==='unauthenticated'){onSessionLost();return}setModalError(err)}finally{setModalBusy(false)}
 }
 async function cancelRequest(rid:string){
  openConfirm({title:t.cancelRequest,text:t.confirmCancel,label:t.cancel,danger:true,run:async key=>{
   await api<RequestRow>('/agents/requests/'+rid+'/cancel',{request_key:key});return t.canceled;
  }});
 }
 async function fetchSnapshot(sample:string):Promise<SnapshotDetail>{
  return api<SnapshotDetail>('/agents/'+encodeURIComponent(agentId)+'/snapshots/'+encodeURIComponent(sample));
 }
 async function viewSnapshot(sample:string){
  setSnapLoading(true);setSnapError(null);setSnapDetail(null);
  try{const d=await fetchSnapshot(sample);setSnapDetail(d);setSnapView('sections')}
  catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setSnapError(e)}finally{setSnapLoading(false)}
 }
 async function downloadSnapshot(sample:string,existing?:SnapshotDetail){
  setSnapError(null);
  try{const d=existing||await fetchSnapshot(sample);downloadJSON('snapshot-'+sample+'.json',d.payload);setNotice(t.snapshotDownloaded)}
  catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setSnapError(e)}
 }
 const scopeT=(s:string)=>t[('scope_'+s) as keyof typeof t] as string;
 const statusLabel=(st:string)=>{const map:Record<string,string>=ru?{online:'В сети',degraded:'Нестабильно',offline:'Не в сети',never_seen:'Не выходил на связь'}:{online:'Online',degraded:'Degraded',offline:'Offline',never_seen:'Never seen'};return map[st]||st};
 const sched=agent?.effective_schedule||null;
 if(loading&&!agent)return <div className="agents-page"><button className="agent-back" id="agent-back" onClick={onBack}>← {t.back}</button><div className="agent-state" role="status">{t.loading}</div></div>;
 if(!agent)return <div className="agents-page"><button className="agent-back" id="agent-back" onClick={onBack}>← {t.back}</button><div className="agent-state" role="alert"><h1>{errCode(error)==='not_found'?t.notFound:errText(error,lang)}</h1><p className="error">{errText(error,lang)}</p><div className="agent-row-actions"><button id="agent-retry" onClick={()=>setRefresh(x=>x+1)}>{t.retry}</button><button onClick={onBack}>{t.back}</button></div></div></div>;
 const archived=!!agent.archived_at,revoked=!!agent.revoked_at;
 const active=agent.active_requests||[];
 const latestInv=agent.latest_inventory_request||null;
 const latestSuccess=agent.latest_successful_inventory_request||null;
 const linkedAssets=agent.latest_inventory_linked_assets||[];
 const discovered=agent.latest_inventory_discovered||[];
 const sectionEntries=snapDetail&&snapDetail.payload&&snapDetail.payload.sections&&typeof snapDetail.payload.sections==='object'&&!Array.isArray(snapDetail.payload.sections)?Object.entries(snapDetail.payload.sections as Record<string,unknown>):[];
 return <div className="agents-page agent-card">
  <button className="agent-back" id="agent-back" onClick={onBack}>← {t.back}</button>
  <div className="agent-page-head"><div><h1>{agent.hostname}</h1><div className="agent-card-meta"><Pill state={archived?'archived':revoked?'revoked':agent.status} label={archived?(ru?'Архив':'Archived'):revoked?(ru?'Отозван':'Revoked'):statusLabel(agent.status)}/><span>{agent.org_name}</span><span>{agent.group?.name||'—'}</span><span>{agent.os} · {agent.arch}</span><span>v{agent.agent_version}</span></div></div>
   {canWrite&&<div className="agent-row-actions">
    {!archived&&!revoked&&<><button id="agent-run-inventory" onClick={()=>void createRequest('inventory')}>{t.inventory}</button><button id="agent-run-config" onClick={()=>void createRequest('config')}>{t.config}</button><button id="agent-run-diagnostics" onClick={()=>void createRequest('diagnostics')}>{t.diagnostics}</button></>}
    {!archived&&!revoked&&<button id="agent-rotate" onClick={()=>openConfirm({title:t.rotate,text:t.confirmRotate,label:t.rotate,run:async key=>{const out=await api<{credential?:string}>('/agents/'+agent.id+'/rotate-credential',{request_key:key,overlap_seconds:0});if(out.credential)setRotated(out.credential);return t.rotated}})}>{t.rotate}</button>}
    {!revoked&&<button id="agent-revoke" className="danger secondary" onClick={()=>openConfirm({title:t.revoke,text:t.confirmRevoke,label:t.revoke,danger:true,run:async key=>{await api('/agents/'+agent.id+'/revoke',{request_key:key});return t.revoked}})}>{t.revoke}</button>}
    {archived?<button id="agent-restore" onClick={()=>openConfirm({title:t.restore,text:t.confirmRestore,label:t.restore,run:async key=>{await api('/agents/'+agent.id+'/restore',{request_key:key,version:agent.version});setRotated('');return t.restored}})}>{t.restore}</button>
     :<button id="agent-archive" className="danger secondary" onClick={()=>openConfirm({title:t.archive,text:t.confirmArchive,label:t.archive,danger:true,run:async key=>{await api('/agents/'+agent.id+'/archive',{request_key:key,version:agent.version});return t.archived}})}>{t.archive}</button>}
   </div>}
  </div>
  {!!notice&&<p className="notice" role="status" id="agent-notice">{notice}</p>}
  {!!actionError&&<p className="error" role="alert">{errText(actionError,lang)}</p>}
  {!!error&&agent&&<p className="error" role="alert">{errText(error,lang)}</p>}
  {rotated&&<div className="agent-secret" role="status"><strong>{t.rotatedSecret}</strong><div className="agent-secret-row"><code id="agent-rotated-secret">{rotated}</code><button type="button" onClick={()=>{void navigator.clipboard?.writeText(rotated).catch(()=>{})}}>{t.copy}</button><button type="button" onClick={()=>setRotated('')}>{t.close}</button></div></div>}
  <section className="panel padded agent-inventory-status" id="agent-inventory-status">
   <div className="agent-section-head"><div><h2>{t.inventoryStatus}</h2><p className="muted">{t.connectionHint}</p></div><button type="button" onClick={()=>setRefresh(x=>x+1)}>{t.refresh}</button></div>
   {latestInv?<>
    <div className="agent-list-item" data-inventory-state={latestInv.state}>
     <div>
      <strong>{requestKindLabel(latestInv.kind,lang)}</strong> <Pill state={latestInv.state} label={requestStateLabel(latestInv.state,lang)}/>
      <div className="muted">{requestReasonLabel(latestInv.reason,lang)} · {t.inventoryStateTime}: {fmtDate(latestInv.updated_at||latestInv.created_at,lang)}</div>
      {latestInv.state==='failed'&&<p className="error" role="alert">{t.inventoryErrorReason}: {requestErrorText(latestInv.error_code,latestInv.error_message,lang)}</p>}
      {latestInv.state==='succeeded'&&latestInv.result_linked&&latestInv.snapshot_sample_id&&<div className="agent-row-actions agent-inventory-result-link"><button type="button" className="secondary" data-open-snapshot={latestInv.snapshot_sample_id} onClick={()=>void viewSnapshot(latestInv.snapshot_sample_id!)}>{t.openSnapshot}</button></div>}
      {latestInv.state==='succeeded'&&!latestInv.result_linked&&<p className="muted" id="agent-inventory-unlinked">{t.inventoryResultUnlinked}</p>}
     </div>
    </div>
    {latestInv.state!=='succeeded'&&(latestSuccess?<div className="agent-list-item" id="agent-last-successful-inventory" data-inventory-state={latestSuccess.state}>
     <div>
      <strong>{t.lastSuccessfulInventory}</strong> <Pill state={latestSuccess.state} label={requestStateLabel(latestSuccess.state,lang)}/>
      <div className="muted">{requestReasonLabel(latestSuccess.reason,lang)} · {t.inventoryStateTime}: {fmtDate(latestSuccess.updated_at||latestSuccess.created_at,lang)}</div>
      {latestSuccess.result_linked&&latestSuccess.snapshot_sample_id?<div className="agent-row-actions"><button type="button" className="secondary" data-open-successful-snapshot={latestSuccess.snapshot_sample_id} onClick={()=>void viewSnapshot(latestSuccess.snapshot_sample_id!)}>{t.openSnapshot}</button></div>:<p className="muted">{t.inventoryResultUnlinked}</p>}
     </div>
    </div>:<p className="muted" id="agent-no-successful-inventory">{t.noSuccessfulInventory}</p>)}
    {(linkedAssets.length>0||discovered.length>0)&&<div className="agent-current-inventory-links" id="agent-current-inventory-links">
     <h3>{t.currentInventoryLinks}</h3><p className="muted">{t.currentInventoryLinksHint}</p>
     <div className="agent-row-actions">
      {linkedAssets.map(a=><button type="button" key={'asset:'+a.id} className="secondary" data-open-linked-asset={a.id} onClick={()=>onOpenAsset?.(a.id)}>{t.linkedAsset}: {a.name}</button>)}
      {discovered.map(d=><button type="button" key={'disc:'+d.id} className="secondary" data-open-discovered={d.id} onClick={()=>onOpenDiscovered?.(d.id)}>{t.discoveredDevice}: {d.label||d.hostname||d.component} · {({unmatched:ru?'Кандидат':'Candidate',ambiguous:ru?'Неоднозначно':'Ambiguous',conflict:ru?'Конфликт':'Conflict'} as Record<string,string>)[d.match_state]||d.match_state}</button>)}
     </div>
    </div>}
    {latestInv.state==='succeeded'&&latestInv.result_linked&&latestInv.snapshot_sample_id&&!linkedAssets.length&&!discovered.length&&<p className="muted">{t.requestResultProcessed}</p>}
   </>:<p className="muted">{t.noInventoryRequests}</p>}
  </section>
  <div className="agent-card-grid">
   <section className="panel padded"><h2>{t.details}</h2><dl className="agent-facts">
    <dt>{t.status}</dt><dd><Pill state={archived?'archived':revoked?'revoked':agent.status} label={archived?(ru?'Архив':'Archived'):revoked?(ru?'Отозван':'Revoked'):statusLabel(agent.status)}/></dd>
    <dt>{t.org}</dt><dd>{agent.org_name}</dd><dt>{t.group}</dt><dd>{agent.group?.name||'—'}</dd>
    <dt>{t.os}</dt><dd>{agent.os} · {agent.arch}</dd><dt>{t.version}</dt><dd>{agent.agent_version}</dd>
    <dt>{t.collector}</dt><dd>{agent.collector_version||'—'}</dd><dt>{t.capabilities}</dt><dd>{agent.capabilities?.length?agent.capabilities.join(', '):'—'}</dd>
    <dt>{t.enrolled}</dt><dd>{fmtDate(agent.enrolled_at,lang)}</dd><dt>{t.lastSeen}</dt><dd>{fmtDate(agent.last_seen_at,lang)}</dd>
    <dt>{t.lastSuccessfulInventory}</dt><dd>{fmtDate(agent.last_inventory_at,lang)}</dd><dt>{t.nextInventory}</dt><dd>{fmtDate(agent.next_inventory_at,lang)}</dd>
    <dt>{t.activeRequests}</dt><dd>{agent.active_request_count}</dd><dt>{t.configRevision}</dt><dd>{agent.config_revision}</dd>
    <dt>{t.role}</dt><dd>{agent.role||org?.role||'—'}</dd>
   </dl></section>
   <div className="agent-card-side">
    <section className="panel padded"><h2>{t.schedule}</h2>{sched?<><p><strong>{scopeT(sched.scope_type)}</strong> · <Pill state={sched.enabled?'online':'offline'} label={sched.enabled?t.enabled:t.disabled}/></p><p>{scheduleSummary(sched,lang)}</p><p className="muted">{t.inherited}: {scopeT(sched.scope_type)}</p></>:<p className="muted">{t.noSchedule}</p>}</section>
    <section className="panel padded"><h2>{t.activeRequests}</h2>{active.length?<div className="agent-list">{active.map(r=><div key={r.id} className="agent-list-item"><div><strong>{requestKindLabel(r.kind,lang)}</strong> <Pill state={r.state} label={requestStateLabel(r.state,lang)}/><div className="muted">{requestReasonLabel(r.reason,lang)} · {fmtDate(r.updated_at||r.created_at,lang)}</div></div>{canWrite&&<button className="secondary" onClick={()=>cancelRequest(r.id)}>{t.cancelRequest}</button>}</div>)}</div>:<p className="muted">{t.empty}</p>}</section>
    <section className="panel padded"><h2>{t.versions}</h2>{agent.versions?.length?<div className="agent-list">{agent.versions.map((v,i)=><div className="agent-list-item" key={i}><div><strong>{v.version}</strong><div className="muted">{v.collector_version||'—'} · {fmtDate(v.at,lang)}</div></div></div>)}</div>:<p className="muted">{t.noVersions}</p>}</section>
   </div>
  </div>
  <section className="panel padded agent-snapshots" id="agent-snapshots">
   <div className="agent-section-head"><div><h2>{t.snapshots}</h2><p className="muted">{t.snapshotsHint}</p></div><button onClick={()=>setRefresh(x=>x+1)} disabled={snapsLoading}>{t.refresh}</button></div>
   {snapsError?<div className="agent-state" role="alert"><p className="error">{errText(snapsError,lang)}</p></div>
    :snapsLoading&&!snaps.length?<p className="muted" role="status">{t.loading}</p>
    :!snaps.length?<p className="muted">{t.noSnapshots}</p>
    :<div className="agent-table-wrap"><table className="agent-table" aria-label={t.snapshots}><thead><tr>
      <th scope="col">sample_id</th><th scope="col">{t.source}</th><th scope="col">{t.collected}</th><th scope="col">{t.received}</th>
      <th scope="col">{t.bytes}</th><th scope="col">{t.warnings}</th><th scope="col">{t.errors}</th><th scope="col"/></tr></thead>
     <tbody>{snaps.map(s=><tr key={s.id} data-snapshot-id={s.sample_id}>
      <td><code className="agent-mono">{s.sample_id}</code></td><td>{s.source==='offline'?t.source_offline:t.source_agent}</td>
      <td>{fmtDate(s.collected_at,lang)}</td><td>{fmtDate(s.received_at,lang)}</td><td>{s.bytes}</td>
      <td>{Array.isArray(s.warnings)?s.warnings.length:0}</td><td>{Array.isArray(s.errors)?s.errors.length:0}</td>
      <td className="agent-cell-actions"><div className="agent-row-actions"><button className="secondary" data-snapshot-view={s.sample_id} onClick={()=>void viewSnapshot(s.sample_id)}>{t.view}</button><button className="secondary" data-snapshot-download={s.sample_id} onClick={()=>void downloadSnapshot(s.sample_id)}>{t.download}</button></div></td>
     </tr>)}</tbody></table></div>}
   {snapLoading&&<p className="muted" role="status">{t.snapshotLoading}</p>}
   {!!snapError&&<p className="error" role="alert">{errText(snapError,lang)}</p>}
   {snapDetail&&<div className="agent-snapshot-view" id="agent-snapshot-view">
    <div className="agent-section-head"><div><h3>{ru?'Просмотр снимка':'Snapshot viewer'}</h3><code className="agent-mono">{snapDetail.sample_id}</code></div>
     <div className="agent-row-actions"><div className="agent-tabs" role="tablist" aria-label={ru?'Формат снимка':'Snapshot format'}>
      <button type="button" role="tab" id="agent-snapshot-tab-sections" aria-selected={snapView==='sections'} onClick={()=>setSnapView('sections')}>{t.sections}</button>
      <button type="button" role="tab" id="agent-snapshot-tab-json" aria-selected={snapView==='json'} onClick={()=>setSnapView('json')}>{t.json}</button>
     </div><button type="button" id="agent-snapshot-download" onClick={()=>void downloadSnapshot(snapDetail.sample_id,snapDetail)}>{t.download}</button><button type="button" id="agent-snapshot-close" onClick={()=>{setSnapDetail(null);setSnapError(null)}}>{t.closeSnapshot}</button></div></div>
    <div className="muted agent-snapshot-meta"><span>{t.source}: {snapDetail.source==='offline'?t.source_offline:t.source_agent}</span><span>{t.collected}: {fmtDate(snapDetail.collected_at,lang)}</span><span>{t.warnings}: {Array.isArray(snapDetail.warnings)?snapDetail.warnings.length:0}</span><span>{t.errors}: {Array.isArray(snapDetail.errors)?snapDetail.errors.length:0}</span><span>SHA-256: <code className="agent-mono">{snapDetail.content_sha256}</code></span></div>
    {snapView==='json'?<pre className="agent-json" id="agent-snapshot-json">{JSON.stringify(snapDetail.payload,null,2)}</pre>
     :sectionEntries.length?<div className="agent-sections">{sectionEntries.map(([key,val])=><details key={key} open className="agent-section-block"><summary>{key}</summary><pre className="agent-json">{JSON.stringify(val,null,2)}</pre></details>)}</div>
     :<pre className="agent-json" id="agent-snapshot-json">{JSON.stringify(snapDetail.payload,null,2)}</pre>}
   </div>}
  </section>
  <section className="panel padded agent-history" id="agent-history">
   <div className="agent-section-head"><div><h2>{t.history}</h2><p className="muted">{t.historyHint}</p></div><button onClick={()=>setRefresh(x=>x+1)} disabled={histLoading}>{t.refresh}</button></div>
   {histError?<div className="agent-state" role="alert"><p className="error">{errText(histError,lang)}</p></div>
    :histLoading&&!history.length?<p className="muted" role="status">{t.loading}</p>
    :!history.length?<p className="muted">{t.noHistory}</p>
    :<div className="agent-list">{history.map(h=><div className="agent-list-item" key={h.kind+':'+h.id} data-history-kind={h.kind}><div><strong>{agentEventText(h,lang)}</strong><div className="muted">{fmtDate(h.occurred_at,lang)} · {actorLabel(h.actor_type,lang)}{h.request_id?<> · {requestKindLabel(h.request_kind,lang)} {h.request_id.slice(0,8)}</>:null}{h.sample_id?<> · {h.sample_id.slice(0,8)}</>:null}</div></div></div>)}</div>}
  </section>
  <Modal open={!!confirm} title={confirm?.title||''} onClose={()=>{if(!modalBusy){setConfirm(null);setModalError(null)}}} busy={modalBusy}>
   {confirm&&<form onSubmit={runConfirm}><p>{confirm.text}</p><p className="muted">{ru?'Действие будет выполнено сервером и записано в аудит.':'The server performs this action and records it in the audit log.'}</p>{!!modalError&&<p className="error" role="alert">{errText(modalError,lang)}</p>}<div className="dialog-actions"><button type="button" disabled={modalBusy} onClick={()=>{setConfirm(null);setModalError(null)}}>{t.cancel}</button><button type="submit" className={confirm.danger?'danger primary':'primary'} disabled={modalBusy}>{modalBusy?t.loading:confirm.label}</button></div></form>}
  </Modal>
 </div>;
}
