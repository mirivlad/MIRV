import {useEffect,useState} from 'react';
import type {Lang} from './i18n';
import {errCode,errText,fmtDate,isAdmin,isWriter,Modal,newKey,orgById,OrgFilter,Pill} from './agentCommon';
import type {Api,Org} from './agentCommon';
import './agent.css';

type Ident={kind:string;value:string;strength:string;source_key?:string};
type Match={id:string;asset_id:string|null;asset_name?:string;match_type:string;created_at?:string};
type Candidate={asset_id:string;name:string;inventory_number?:string;serial_number?:string;accounting?:string};
type Disc={id:string;org_id:string;observation_id:string;asset_id?:string|null;asset_name?:string|null;kind:string;severity:string;status:string;details:Record<string,unknown>;version:number;created_at:string;hostname?:string;component?:string};
type Sugg={id:string;org_id:string;observation_id:string;serial_normalized:string;candidate_asset_id?:string|null;candidate_asset_name?:string|null;candidate_stock_item_id?:string|null;candidate_stock_item_name?:string|null;candidate_quantity?:string|null;status:string;version:number;details:Record<string,unknown>;hostname?:string;component?:string};
type InvSugg={id:string;org_id:string;system_observation_id:string;component_observation_id?:string|null;operation:'install_asset'|'move_component'|'accept_component'|'remove_component';asset_id?:string|null;asset_name?:string|null;asset_serial_number?:string|null;source_host_id?:string|null;source_host_name?:string|null;target_host_id?:string|null;target_host_name?:string|null;status:string;version:number;details:Record<string,unknown>;created_at:string;updated_at:string};
type Row={id:string;org_id:string;entity_kind:string;source:string;agent_id:string|null;snapshot_id:string;hostname:string;facts:Record<string,unknown>;match_state:string;manual_action?:string;primary_adopted_at?:string|null;primary_adopted?:boolean;version:number;first_seen_at:string;last_seen_at:string;identifiers:Ident[];strong_identifiers:Ident[];candidate_asset_ids:string[];matches:Match[]};
type Detail=Row&{source:string;snapshot_collected_at?:string;snapshot_received_at?:string;snapshot_sample_id?:string;candidates:Candidate[];discrepancies:Disc[];stock_suggestions:Sugg[];inventory_suggestions:InvSugg[]};
type Policy={org_id:string;auto_create_unrecorded:boolean;retention_days:number;version:number;role?:string};

const labels={
 ru:{title:'Обнаруженные устройства',hint:'Обнаруженное агентом и учётные карточки Inventory разделены. Новые устройства остаются кандидатами; принятие ПК на учёт создаёт и его комплектующие как первичную инвентаризацию без складских движений. Auto-create выключен по умолчанию.',
 org:'Организация',match:'Сопоставление',search:'Поиск по хосту, идентификатору или фактам',all:'Все',refresh:'Обновить',loading:'Загрузка…',retry:'Повторить',
 unmatched:'Кандидат',matched:'Сопоставлено',ambiguous:'Неоднозначно',conflict:'Конфликт',ignored:'Игнорируется',
 host:'Хост',source:'Источник',source_agent:'Агент',source_offline:'Offline JSON',kind:'Объект',system:'Система',component:'Компонент',
 strong:'Сильные ID',matches:'Сопоставлено с',candidates:'Кандидаты',lastSeen:'Последнее наблюдение',actions:'Действия',open:'Сопоставить',
 empty:'Обнаруженных устройств нет',emptyHint:'Загрузите снимок агента или offline JSON; устройство появится как кандидат.',
 prev:'Назад',next:'Далее',detailTitle:'Сопоставление устройства',close:'Закрыть',identifiers:'Идентификаторы',facts:'Факты',sourceData:'Источник снимка',
 linkExisting:'Привязать существующий актив',createAsset:'Создать карточку unrecorded',ignore:'Игнорировать',unlink:'Отменить привязку',
 noCandidates:'Нет доступных кандидатов в этой организации. Можно создать карточку или игнорировать.',
 matchSaved:'Решение по устройству сохранено',actionError:'Не удалось выполнить действие',noMatches:'Сейчас не привязано',
 discrepancies:'Расхождения',discHint:'Расхождения и история не меняют учётные поля, размещение и списание Inventory автоматически.',
 discStatus:'Статус расхождения',openDisc:'Открыто',ackDisc:'Принято',ignDisc:'Игнорируется',
 acknowledge:'Принять к сведению',discIgnore:'Игнорировать',reopen:'Открыть снова',noDisc:'Расхождений нет',discResolved:'Расхождение обновлено',
 stockSuggestions:'Предложения склада',suggHint:'Подтверждение использует существующую транзакцию Inventory lifecycle (extract из партии) и не меняет склад автоматически.',
 suggStatus:'Статус предложения',suggested:'Предложение',confirmed:'Подтверждено',rejected:'Отклонено',stale:'Устарело',
 confirmSugg:'Подтвердить',rejectSugg:'Отклонить',noSugg:'Предложений склада нет',suggResolved:'Предложение обновлено',noStockCandidate:'Нет подходящей складской позиции для подтверждения',
 inventorySuggestions:'Сверка состава с учётом',invSuggHint:'Предложения используют штатные операции Inventory lifecycle/stock и меняют учёт только после подтверждения. Повторный снимок актуализирует предложения, исчезнувшее основание аннулирует их.',invResolved:'Предложение сверки обновлено',noInvSugg:'Предложений сверки нет',
 inv_install_asset:'Установить самостоятельный актив',inv_move_component:'Переместить из другого ПК',inv_accept_component:'Принять на учёт',inv_remove_component:'Демонтировать на склад',invSource:'Откуда',invTarget:'Куда',invAsset:'Актив',
 policy:'Политика организации',autoCreate:'Автосоздание карточки unrecorded',savePolicy:'Сохранить политику',policySaved:'Политика сохранена',
 policyHint:'По умолчанию выключено. Включение разрешает создавать unrecorded-карточки ПК и привязанные комплектующие (первичная инвентаризация) для новых систем с сильными идентификаторами и повторной проверкой; склад не требуется.',
 noPolicyOrgs:'Нет доступных организаций',needWrite:'Только владелец или администратор организации может менять политику.',policyReadOnly:'Только чтение',
 primaryAdopted:'Принят на учёт',serial:'Серийный номер',candidateStock:'Кандидат склада',quantity:'Остаток',hostObserved:'Хост / компонент',noCandidate:'—',
 dialogDetail:'Данные наблюдения',version:'Версия',linkedAsset:'Актив'},
 en:{title:'Discovered devices',hint:'Agent discoveries and Inventory accounting cards are separate. New devices remain candidates; accepting a PC also records its components as primary inventory without stock movements. Auto-create is off by default.',
 org:'Organization',match:'Match',search:'Search host, identifier or facts',all:'All',refresh:'Refresh',loading:'Loading…',retry:'Retry',
 unmatched:'Candidate',matched:'Matched',ambiguous:'Ambiguous',conflict:'Conflict',ignored:'Ignored',
 host:'Host',source:'Source',source_agent:'Agent',source_offline:'Offline JSON',kind:'Entity',system:'System',component:'Component',
 strong:'Strong IDs',matches:'Matched to',candidates:'Candidates',lastSeen:'Last seen',actions:'Actions',open:'Match',
 empty:'No discovered devices',emptyHint:'Upload an agent or offline JSON snapshot; the device appears as a candidate.',
 prev:'Previous',next:'Next',detailTitle:'Device matching',close:'Close',identifiers:'Identifiers',facts:'Facts',sourceData:'Snapshot source',
 linkExisting:'Link existing asset',createAsset:'Create unrecorded card',ignore:'Ignore',unlink:'Unlink',
 noCandidates:'No candidate assets are available in this organization. Create a card or ignore.',
 matchSaved:'Device decision saved',actionError:'Action failed',noMatches:'Not linked yet',
 discrepancies:'Discrepancies',discHint:'Discrepancies and history never change Inventory accounting, placement or disposal automatically.',
 discStatus:'Discrepancy status',openDisc:'Open',ackDisc:'Acknowledged',ignDisc:'Ignored',
 acknowledge:'Acknowledge',discIgnore:'Ignore',reopen:'Reopen',noDisc:'No discrepancies',discResolved:'Discrepancy updated',
 stockSuggestions:'Stock suggestions',suggHint:'Confirmation reuses the existing Inventory lifecycle transaction (extract from a lot); the warehouse is never changed automatically.',
 suggStatus:'Suggestion status',suggested:'Suggested',confirmed:'Confirmed',rejected:'Rejected',stale:'Stale',
 confirmSugg:'Confirm',rejectSugg:'Reject',noSugg:'No stock suggestions',suggResolved:'Suggestion updated',noStockCandidate:'No matching stock item is available for confirmation',
 inventorySuggestions:'Composition reconciliation',invSuggHint:'Proposals use standard Inventory lifecycle/stock operations and change accounting only after confirmation. A new snapshot refreshes proposals and stales vanished reasons.',invResolved:'Reconciliation suggestion updated',noInvSugg:'No reconciliation suggestions',
 inv_install_asset:'Install standalone asset',inv_move_component:'Move from another PC',inv_accept_component:'Accept into accounting',inv_remove_component:'Dismount to warehouse',invSource:'From',invTarget:'To',invAsset:'Asset',
 policy:'Organization policy',autoCreate:'Auto-create unrecorded card',savePolicy:'Save policy',policySaved:'Policy saved',
 policyHint:'Off by default. When enabled, unrecorded PC cards and attached components (primary inventory) are created only for new systems with strong identifiers and a recheck; no stock is required.',
 noPolicyOrgs:'No accessible organizations',needWrite:'Only an organization owner or administrator can change the policy.',policyReadOnly:'Read only',
 primaryAdopted:'Adopted',serial:'Serial number',candidateStock:'Stock candidate',quantity:'Balance',hostObserved:'Host / component',noCandidate:'—',
 dialogDetail:'Observation details',version:'Version',linkedAsset:'Asset'}
};

export function AgentDiscovered({api,orgs,lang,onSessionLost,initialId}:{api:Api;orgs:Org[];lang:Lang;onSessionLost:()=>void;initialId?:string}){
 const t=labels[lang];
 const [org,setOrg]=useState(''),[match,setMatch]=useState(''),[query,setQuery]=useState(''),[offset,setOffset]=useState(0);
 const [rows,setRows]=useState<Row[]>([]),[loading,setLoading]=useState(false),[error,setError]=useState<unknown>(null),[refresh,setRefresh]=useState(0);
 const [openId,setOpenId]=useState(''),[detail,setDetail]=useState<Detail|null>(null),[detailLoading,setDetailLoading]=useState(false),[detailError,setDetailError]=useState<unknown>(null);
 const [selectedAsset,setSelectedAsset]=useState(''),[actionBusy,setActionBusy]=useState(false),[actionError,setActionError]=useState<unknown>(null),[notice,setNotice]=useState('');
 const [policies,setPolicies]=useState<Record<string,Policy>>({}),[policyLoading,setPolicyLoading]=useState(false),[policyError,setPolicyError]=useState<unknown>(null),[savingOrg,setSavingOrg]=useState(''),[policyNotice,setPolicyNotice]=useState('');
 const [discStatus,setDiscStatus]=useState(''),[disc,setDisc]=useState<Disc[]>([]),[discLoading,setDiscLoading]=useState(false),[discError,setDiscError]=useState<unknown>(null),[discNotice,setDiscNotice]=useState('');
 const [suggStatus,setSuggStatus]=useState(''),[sugg,setSugg]=useState<Sugg[]>([]),[suggLoading,setSuggLoading]=useState(false),[suggError,setSuggError]=useState<unknown>(null),[suggNotice,setSuggNotice]=useState('');
 useEffect(()=>{
  let alive=true;setLoading(true);setError(null);
  const p=new URLSearchParams();
  if(org)p.set('org_id',org);if(match)p.set('match_state',match);if(query.trim())p.set('q',query.trim());p.set('offset',String(offset));
  api<Row[]>('/agents/discovered?'+p.toString()).then(list=>{if(alive){setRows(list);setLoading(false)}}).catch(e=>{
   if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setError(e);setLoading(false);
  });
  return()=>{alive=false};
 },[api,org,match,query,offset,refresh,onSessionLost]);
 useEffect(()=>{
  let alive=true;setPolicyLoading(true);setPolicyError(null);
  const target=org?orgs.filter(o=>o.id===org):orgs;
  Promise.all(target.map(async o=>[o.id,await api<Policy>('/agents/policies/'+o.id)] as const))
   .then(entries=>{if(alive){setPolicies(Object.fromEntries(entries));setPolicyLoading(false)}})
   .catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setPolicyError(e);setPolicyLoading(false)});
  return()=>{alive=false};
 },[api,org,orgs,refresh,onSessionLost]);
 useEffect(()=>{
  let alive=true;setDiscLoading(true);setDiscError(null);
  const p=new URLSearchParams();if(org)p.set('org_id',org);if(discStatus)p.set('status',discStatus);p.set('offset','0');
  api<Disc[]>('/agents/discrepancies?'+p.toString()).then(list=>{if(alive){setDisc(list);setDiscLoading(false)}})
   .catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setDiscError(e);setDiscLoading(false)});
  return()=>{alive=false};
 },[api,org,discStatus,refresh,onSessionLost]);
 useEffect(()=>{
  let alive=true;setSuggLoading(true);setSuggError(null);
  const p=new URLSearchParams();if(org)p.set('org_id',org);if(suggStatus)p.set('status',suggStatus);p.set('offset','0');
  api<Sugg[]>('/agents/stock-suggestions?'+p.toString()).then(list=>{if(alive){setSugg(list);setSuggLoading(false)}})
   .catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setSuggError(e);setSuggLoading(false)});
  return()=>{alive=false};
 },[api,org,suggStatus,refresh,onSessionLost]);
 async function loadDetail(id:string){
  setDetailLoading(true);setDetailError(null);
  try{const d=await api<Detail>('/agents/discovered/'+id);setDetail(d);setSelectedAsset(d.candidates?.[0]?.asset_id||'')}
  catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setDetailError(e)}
  finally{setDetailLoading(false)}
 }
 async function openDetail(id:string){
  setOpenId(id);setDetail(null);setActionError(null);setNotice('');setSelectedAsset('');await loadDetail(id);
 }
 function closeDetail(){setOpenId('');setDetail(null);setDetailError(null);setActionError(null)}
 useEffect(()=>{if(initialId)void openDetail(initialId)},[initialId])
 async function reloadAll(){setRefresh(x=>x+1)}
 async function matchAction(action:'link_existing'|'create_asset'|'ignore'|'unlink'){
  if(!detail||actionBusy)return;
  if(action==='link_existing'&&!selectedAsset)return;
  setActionBusy(true);setActionError(null);setNotice('');
  try{
   const body:Record<string,unknown>={action,version:detail.version,request_key:newKey()};
   if(action==='link_existing')body.asset_id=selectedAsset;
   const updated=await api<Detail>('/agents/discovered/'+detail.id+'/match',body);
   setDetail({...detail,...updated});
   setSelectedAsset(body.asset_id?String(body.asset_id):(updated.candidates?.[0]?.asset_id||''));
   setNotice(t.matchSaved);await reloadAll();
  }catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setActionError(e)}
  finally{setActionBusy(false)}
 }
 async function savePolicy(orgId:string){
  const pol=policies[orgId];if(!pol||savingOrg)return;const o=orgById(orgs,orgId);if(!isAdmin(o))return;
  setSavingOrg(orgId);setPolicyError(null);setPolicyNotice('');
  try{
   const saved=await api<Policy>('/agents/policies/'+orgId,{auto_create_unrecorded:pol.auto_create_unrecorded,
    retention_days:pol.retention_days??365,version:pol.version,request_key:newKey()});
   setPolicies(prev=>({...prev,[orgId]:saved}));setPolicyNotice(t.policySaved);await reloadAll();
  }catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setPolicyError(e)}
  finally{setSavingOrg('')}
 }
 async function resolveDisc(id:string,action:'acknowledge'|'ignore'|'open'){
  const row=disc.find(d=>d.id===id);if(!row)return;setDiscError(null);setDiscNotice('');
  try{await api('/agents/discrepancies/'+id+'/resolve',{action,version:row.version,request_key:newKey()});setDiscNotice(t.discResolved);await reloadAll()}
  catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setDiscError(e)}
 }
 async function resolveSugg(id:string,action:'confirm'|'reject'){
  const row=sugg.find(d=>d.id===id);if(!row)return;setSuggError(null);setSuggNotice('');
  try{await api('/agents/stock-suggestions/'+id+'/resolve',{action,version:row.version,request_key:newKey()});setSuggNotice(t.suggResolved);await reloadAll()}
  catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}await reloadAll();setSuggError(e)}
 }
 async function resolveInv(id:string,action:'confirm'|'reject'){
  if(!detail)return;const row=detail.inventory_suggestions?.find(g=>g.id===id);if(!row)return;
  setActionBusy(true);setActionError(null);setNotice('');
  try{
   await api('/agents/inventory-suggestions/'+id+'/resolve',{action,version:row.version,request_key:newKey()});
   const fresh=await api<Detail>('/agents/discovered/'+detail.id);setDetail(fresh);setNotice(t.invResolved);await reloadAll();
  }catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}try{const fresh=await api<Detail>('/agents/discovered/'+detail.id);setDetail(fresh)}catch{}setActionError(e)}
  finally{setActionBusy(false)}
 }
 const matchLabel=(s:string)=>t[s as keyof typeof t] as string;
 const sourceLabel=(s:string)=>s==='offline'?t.source_offline:t.source_agent;
 const targetOrgs=org?orgs.filter(o=>o.id===org):orgs;
 const candidateOptions=detail?.candidates||[];
 return <div className="agents-page agent-discovered">
  <div className="agent-page-head"><div><h1>{t.title}</h1></div><button id="agent-discovered-refresh" onClick={()=>void reloadAll()} disabled={loading}>{t.refresh}</button></div>
  <p className="agent-hint">{t.hint}</p>
  <div className="agent-filters" role="search" aria-label={t.title}>
   <OrgFilter id="agent-discovered-f-org" orgs={orgs} value={org} lang={lang} onChange={v=>{setOrg(v);setOffset(0)}}/>
   <label className="agent-field"><span>{t.match}</span><select id="agent-discovered-f-match" value={match} onChange={e=>{setMatch(e.target.value);setOffset(0)}}>
    <option value="">{t.all}</option><option value="unmatched">{t.unmatched}</option><option value="matched">{t.matched}</option>
    <option value="ambiguous">{t.ambiguous}</option><option value="conflict">{t.conflict}</option><option value="ignored">{t.ignored}</option>
   </select></label>
   <label className="agent-field agent-query"><span>{t.search}</span><input id="agent-discovered-f-q" type="search" maxLength={255} value={query} onChange={e=>{setQuery(e.target.value);setOffset(0)}}/></label>
  </div>
  {error?<div className="agent-state" role="alert"><p className="error">{errText(error,lang)}</p><button id="agent-discovered-retry" onClick={()=>void reloadAll()}>{t.retry}</button></div>
   :loading&&!rows.length?<div className="agent-state" role="status">{t.loading}</div>
   :!rows.length?<div className="agent-state agent-empty"><h2>{t.empty}</h2><p className="muted">{t.emptyHint}</p></div>
   :<div className="panel agent-table-wrap">
    <table id="agent-discovered-table" className="agent-table agent-desktop-table" aria-label={t.title}><thead><tr>
     <th scope="col">{t.host}</th><th scope="col">{t.org}</th><th scope="col">{t.source}</th><th scope="col">{t.kind}</th>
     <th scope="col">{t.match}</th><th scope="col">{t.strong}</th><th scope="col">{t.matches}</th><th scope="col">{t.lastSeen}</th><th scope="col"/></tr></thead>
     <tbody>{rows.map(r=><tr key={r.id} data-observation-id={r.id}>
      <td><button className="agent-link" onClick={()=>void openDetail(r.id)}>{r.hostname||t.noCandidate}</button><div className="agent-sub">{r.facts?.component?String(r.facts.component):r.entity_kind}</div></td>
      <td>{orgById(orgs,r.org_id)?.name||r.org_id}</td><td>{sourceLabel(r.source)}</td><td>{r.entity_kind==='system'?t.system:t.component}</td>
      <td><Pill state={r.match_state} label={matchLabel(r.match_state)}/></td>
      <td className="agent-mono">{r.strong_identifiers.length?r.strong_identifiers.map(x=>x.kind+'='+x.value).join(', '):'—'}</td>
      <td>{r.matches.length?r.matches.map(m=>m.asset_name||m.asset_id||t.linkedAsset).join(', '):(r.candidate_asset_ids.length?`${t.candidates}: ${r.candidate_asset_ids.length}`:t.noCandidate)}</td>
      <td>{fmtDate(r.last_seen_at,lang)}</td>
      <td className="agent-cell-actions"><button className="secondary" data-discovered-open={r.id} onClick={()=>void openDetail(r.id)}>{t.open}</button></td>
     </tr>)}</tbody></table>
    <div className="agent-mobile-list">{rows.map(r=><article key={r.id} className="agent-mobile-card" data-observation-id={r.id}>
     <button className="agent-link" onClick={()=>void openDetail(r.id)}>{r.hostname||t.noCandidate}</button>
     <div className="muted">{orgById(orgs,r.org_id)?.name||r.org_id} · {sourceLabel(r.source)} · {r.entity_kind==='system'?t.system:t.component}</div>
     <div className="agent-mobile-meta"><Pill state={r.match_state} label={matchLabel(r.match_state)}/><span>{r.strong_identifiers.length?r.strong_identifiers.map(x=>x.kind+'='+x.value).join(', '):'—'}</span></div>
     <button className="secondary" onClick={()=>void openDetail(r.id)}>{t.open}</button>
    </article>)}</div>
   </div>}
  <div className="agent-pager"><button disabled={!offset||loading} onClick={()=>setOffset(x=>Math.max(0,x-100))}>{t.prev}</button><button disabled={rows.length<100||loading} onClick={()=>setOffset(x=>x+100)}>{t.next}</button></div>
  <Modal open={!!openId} title={t.detailTitle} onClose={closeDetail} busy={detailLoading||actionBusy}>
   {detailLoading&&!detail&&<p role="status">{t.loading}</p>}
   {!!detailError&&<p className="error" role="alert">{errText(detailError,lang)}</p>}
   {detail&&<div className="agent-discovered-detail">
    <div className="agent-card-meta"><strong>{detail.hostname||t.noCandidate}</strong><span>{orgById(orgs,detail.org_id)?.name||detail.org_id}</span><Pill state={detail.match_state} label={matchLabel(detail.match_state)}/><span>{detail.entity_kind==='system'?t.system:t.component}</span><span>v{detail.version}</span>{detail.primary_adopted_at&&<span>{t.primaryAdopted}</span>}</div>
    {notice&&<p className="notice" role="status" id="agent-discovered-notice">{notice}</p>}
    {!!actionError&&<p className="error" role="alert" id="agent-discovered-action-error">{errText(actionError,lang)}</p>}
    <section><h3>{t.identifiers}</h3><div className="agent-identifier-list">
     {detail.identifiers.length?detail.identifiers.map((i,idx)=><div className="agent-list-item" key={i.kind+i.value+idx}><span><span className="agent-pill" data-state={i.strength==='strong'?'matched':'pending'}>{i.strength==='strong'?(lang==='ru'?'Сильный':'Strong'):(lang==='ru'?'Слабый':'Weak')}</span> <code className="agent-mono">{i.kind} = {i.value}</code></span></div>):<p className="muted">—</p>}
    </div></section>
    <section><h3>{t.facts}</h3><dl className="agent-facts">
     {Object.entries(detail.facts||{}).slice(0,30).map(([k,v])=><div key={k} style={{display:'contents'}}><dt>{k}</dt><dd>{typeof v==='string'||typeof v==='number'||typeof v==='boolean'?String(v):JSON.stringify(v)}</dd></div>)}
    </dl></section>
    <section><h3>{t.sourceData}</h3><dl className="agent-facts">
     <dt>{t.source}</dt><dd>{sourceLabel(detail.source)}</dd>
     <dt>sample_id</dt><dd><code className="agent-mono">{detail.snapshot_sample_id||'—'}</code></dd>
     <dt>{t.lastSeen}</dt><dd>{fmtDate(detail.last_seen_at,lang)}</dd>
    </dl></section>
    <section><h3>{t.matches}</h3>
     {detail.matches.length?<div className="agent-list">{detail.matches.map(m=><div className="agent-list-item" key={m.id}><span>{m.asset_name||m.asset_id}</span><span className="muted">{m.match_type}</span></div>)}</div>:<p className="muted">{t.noMatches}</p>}
    </section>
    {isWriter(orgById(orgs,detail.org_id))&&<form className="agent-discovered-actions" onSubmit={e=>{e.preventDefault();void matchAction('link_existing')}}>
     <label>{t.candidates}
      <select id="agent-discovered-asset" value={selectedAsset} disabled={actionBusy||!candidateOptions.length} onChange={e=>setSelectedAsset(e.target.value)}>
       <option value="">{t.noCandidate}</option>
       {candidateOptions.map(c=><option key={c.asset_id} value={c.asset_id}>{c.name}{c.serial_number?` · ${c.serial_number}`:''}{c.accounting?` · ${c.accounting}`:''}</option>)}
      </select>
     </label>
     {!candidateOptions.length&&<p className="muted">{t.noCandidates}</p>}
     <div className="agent-row-actions">
      <button type="submit" id="agent-discovered-link" className="primary" disabled={actionBusy||!selectedAsset}>{t.linkExisting}</button>
      {detail.entity_kind==='system'&&!detail.matches.length&&<button type="button" id="agent-discovered-create" disabled={actionBusy} onClick={()=>void matchAction('create_asset')}>{t.createAsset}</button>}
      <button type="button" id="agent-discovered-ignore" disabled={actionBusy} onClick={()=>void matchAction('ignore')}>{t.ignore}</button>
      {detail.matches.length>0&&<button type="button" id="agent-discovered-unlink" disabled={actionBusy} onClick={()=>void matchAction('unlink')}>{t.unlink}</button>}
     </div>
    </form>}
    {detail.discrepancies.length>0&&<section><h3>{t.discrepancies}</h3><div className="agent-list">
     {detail.discrepancies.map(d=><div className="agent-list-item" key={d.id}><span>{d.kind} · <Pill state={d.status} label={t[d.status as keyof typeof t] as string}/></span><span className="muted">{d.status}</span></div>)}
    </div></section>}
    {detail.inventory_suggestions.length>0&&<section><h3>{t.inventorySuggestions}</h3><p className="muted">{t.invSuggHint}</p><div className="agent-list">
     {detail.inventory_suggestions.map(g=><div className="agent-list-item" key={g.id} data-inventory-suggestion-id={g.id}>
      <span><strong>{t[('inv_'+g.operation) as keyof typeof t] as string}</strong>{g.asset_name?` · ${t.invAsset}: ${g.asset_name}${g.asset_serial_number?` (${g.asset_serial_number})`:''}`:''}{g.source_host_name?` · ${t.invSource}: ${g.source_host_name}`:''}{g.target_host_name?` · ${t.invTarget}: ${g.target_host_name}`:''}</span>
      <span className="agent-row-actions"><Pill state={g.status} label={t[g.status as keyof typeof t] as string}/>{g.status==='suggested'&&isWriter(orgById(orgs,detail.org_id))&&<><button type="button" className="secondary" disabled={actionBusy} data-inv-confirm={g.id} onClick={()=>void resolveInv(g.id,'confirm')}>{t.confirmSugg}</button><button type="button" disabled={actionBusy} data-inv-reject={g.id} onClick={()=>void resolveInv(g.id,'reject')}>{t.rejectSugg}</button></>}</span>
     </div>)}
    </div></section>}
    {detail.stock_suggestions.length>0&&<section><h3>{t.stockSuggestions}</h3><div className="agent-list">
     {detail.stock_suggestions.map(g=><div className="agent-list-item" key={g.id}><span className="agent-mono">{g.serial_normalized}</span><Pill state={g.status} label={t[g.status as keyof typeof t] as string}/></div>)}
    </div></section>}
    <div className="agent-row-actions"><button type="button" id="agent-discovered-close" onClick={closeDetail} disabled={actionBusy}>{t.close}</button></div>
   </div>}
  </Modal>

  <section className="panel padded" aria-labelledby="agent-policy-heading">
   <div className="agent-section-head"><div><h2 id="agent-policy-heading">{t.policy}</h2><p className="agent-hint">{t.policyHint}</p></div></div>
   {!!policyError&&<p className="error" role="alert">{errText(policyError,lang)}</p>}
   {!!policyNotice&&<p className="notice" role="status" id="agent-policy-notice">{policyNotice}</p>}
   {policyLoading&&!targetOrgs.length?<p role="status">{t.loading}</p>:!targetOrgs.length?<p className="muted">{t.noPolicyOrgs}</p>:
    <div className="agent-policy-grid">{targetOrgs.map(o=>{
     const pol=policies[o.id];if(!pol)return null;const admin=isAdmin(o);const busy=savingOrg===o.id;
     return <section className="agent-policy-card" key={o.id} data-policy-org={o.id}>
      <strong>{o.name}</strong>
      <label className="agent-check"><input type="checkbox" id={'agent-policy-auto-'+o.id} checked={pol.auto_create_unrecorded} disabled={!admin||busy} onChange={e=>setPolicies(prev=>({...prev,[o.id]:{...pol,auto_create_unrecorded:e.target.checked}}))}/><span>{t.autoCreate}</span></label>
      <div className="agent-row-actions">{admin?<button type="button" id={'agent-policy-save-'+o.id} data-policy-save={o.id} disabled={busy} onClick={()=>void savePolicy(o.id)}>{busy?t.loading:t.savePolicy}</button>:<span className="muted">{t.policyReadOnly}</span>}</div>
     </section>;
    })}</div>}
   {targetOrgs.length>0&&!targetOrgs.some(o=>isAdmin(o))&&<p className="muted">{t.needWrite}</p>}
  </section>

  <section className="panel padded" aria-labelledby="agent-disc-heading">
   <div className="agent-section-head"><div><h2 id="agent-disc-heading">{t.discrepancies}</h2><p className="agent-hint">{t.discHint}</p></div>
    <label className="agent-field"><span>{t.discStatus}</span><select id="agent-discovered-disc-status" value={discStatus} onChange={e=>setDiscStatus(e.target.value)}>
     <option value="">{t.all}</option><option value="open">{t.openDisc}</option><option value="acknowledged">{t.ackDisc}</option><option value="ignored">{t.ignDisc}</option>
    </select></label></div>
   {!!discError&&<p className="error" role="alert">{errText(discError,lang)}</p>}
   {!!discNotice&&<p className="notice" role="status" id="agent-disc-notice">{discNotice}</p>}
   {discLoading&&!disc.length?<p role="status">{t.loading}</p>:!disc.length?<p className="muted">{t.noDisc}</p>:
    <div className="agent-table-wrap"><table className="agent-table agent-desktop-table"><thead><tr><th scope="col">{t.kind}</th><th scope="col">{t.hostObserved}</th><th scope="col">{t.linkedAsset}</th><th scope="col">{t.match}</th><th scope="col"/></tr></thead>
     <tbody>{disc.map(d=>{const admin=isWriter(orgById(orgs,d.org_id));return <tr key={d.id} data-discrepancy-id={d.id}>
      <td><strong>{d.kind}</strong><div className="agent-sub">{d.component||''}</div></td><td>{d.hostname||'—'}</td><td>{d.asset_name||'—'}</td>
      <td><Pill state={d.status} label={d.status==='open'?t.openDisc:d.status==='acknowledged'?t.ackDisc:t.ignDisc}/></td>
      <td className="agent-cell-actions">{admin&&<div className="agent-row-actions">
       {d.status==='open'&&<><button type="button" data-discrepancy-action="acknowledge" data-discrepancy-id={d.id} onClick={()=>void resolveDisc(d.id,'acknowledge')}>{t.acknowledge}</button><button type="button" data-discrepancy-action="ignore" data-discrepancy-id={d.id} onClick={()=>void resolveDisc(d.id,'ignore')}>{t.discIgnore}</button></>}
       {d.status!=='open'&&<button type="button" data-discrepancy-action="open" data-discrepancy-id={d.id} onClick={()=>void resolveDisc(d.id,'open')}>{t.reopen}</button>}
      </div>}</td></tr>;
     })}</tbody></table>
     <div className="agent-mobile-list">{disc.map(d=>{const admin=isWriter(orgById(orgs,d.org_id));return <article className="agent-mobile-card" key={d.id} data-discrepancy-id={d.id}>
      <strong>{d.kind} · {d.component||d.hostname||'—'}</strong><div className="agent-mobile-meta"><Pill state={d.status} label={d.status==='open'?t.openDisc:d.status==='acknowledged'?t.ackDisc:t.ignDisc}/><span>{d.asset_name||'—'}</span></div>
      {admin&&<div className="agent-row-actions">{d.status==='open'&&<><button type="button" onClick={()=>void resolveDisc(d.id,'acknowledge')}>{t.acknowledge}</button><button type="button" onClick={()=>void resolveDisc(d.id,'ignore')}>{t.discIgnore}</button></>}{d.status!=='open'&&<button type="button" onClick={()=>void resolveDisc(d.id,'open')}>{t.reopen}</button>}</div>}
     </article>})}</div>
    </div>}
  </section>

  <section className="panel padded" aria-labelledby="agent-sugg-heading">
   <div className="agent-section-head"><div><h2 id="agent-sugg-heading">{t.stockSuggestions}</h2><p className="agent-hint">{t.suggHint}</p></div>
    <label className="agent-field"><span>{t.suggStatus}</span><select id="agent-discovered-sugg-status" value={suggStatus} onChange={e=>setSuggStatus(e.target.value)}>
     <option value="">{t.all}</option><option value="suggested">{t.suggested}</option><option value="confirmed">{t.confirmed}</option><option value="rejected">{t.rejected}</option><option value="stale">{t.stale}</option>
    </select></label></div>
   {!!suggError&&<p className="error" role="alert">{errText(suggError,lang)}</p>}
   {!!suggNotice&&<p className="notice" role="status" id="agent-sugg-notice">{suggNotice}</p>}
   {suggLoading&&!sugg.length?<p role="status">{t.loading}</p>:!sugg.length?<p className="muted">{t.noSugg}</p>:
    <div className="agent-table-wrap"><table className="agent-table agent-desktop-table"><thead><tr><th scope="col">{t.serial}</th><th scope="col">{t.candidateStock}</th><th scope="col">{t.quantity}</th><th scope="col">{t.hostObserved}</th><th scope="col">{t.match}</th><th scope="col"/></tr></thead>
     <tbody>{sugg.map(g=>{const admin=isWriter(orgById(orgs,g.org_id));const canConfirm=!!g.candidate_stock_item_id;return <tr key={g.id} data-stock-suggestion-id={g.id}>
      <td className="agent-mono">{g.serial_normalized}</td><td>{g.candidate_stock_item_name||'—'}</td><td>{g.candidate_quantity??'—'}</td><td>{g.hostname||'—'}{g.component?<div className="agent-sub">{g.component}</div>:null}</td>
      <td><Pill state={g.status} label={t[g.status as keyof typeof t] as string}/></td>
      <td className="agent-cell-actions">{admin&&g.status==='suggested'&&<div className="agent-row-actions">
       <button type="button" data-suggestion-action="confirm" data-stock-suggestion-id={g.id} disabled={!canConfirm} title={!canConfirm?t.noStockCandidate:undefined} onClick={()=>void resolveSugg(g.id,'confirm')}>{t.confirmSugg}</button>
       <button type="button" data-suggestion-action="reject" data-stock-suggestion-id={g.id} onClick={()=>void resolveSugg(g.id,'reject')}>{t.rejectSugg}</button>
      </div>}</td></tr>;
     })}</tbody></table>
     <div className="agent-mobile-list">{sugg.map(g=>{const admin=isWriter(orgById(orgs,g.org_id));return <article className="agent-mobile-card" key={g.id} data-stock-suggestion-id={g.id}>
      <strong className="agent-mono">{g.serial_normalized}</strong><div className="muted">{g.candidate_stock_item_name||'—'} · {g.candidate_quantity??'—'} · {g.hostname||'—'}</div>
      <div className="agent-mobile-meta"><Pill state={g.status} label={t[g.status as keyof typeof t] as string}/></div>
      {admin&&g.status==='suggested'&&<div className="agent-row-actions"><button type="button" disabled={!g.candidate_stock_item_id} onClick={()=>void resolveSugg(g.id,'confirm')}>{t.confirmSugg}</button><button type="button" onClick={()=>void resolveSugg(g.id,'reject')}>{t.rejectSugg}</button></div>}
     </article>})}</div>
    </div>}
  </section>
 </div>;
}
