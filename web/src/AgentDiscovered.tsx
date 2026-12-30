import {useEffect,useState} from 'react';
import type {Lang} from './i18n';
import {errCode,errText,fmtDate,isWriter,newKey,orgById,OrgFilter,Pill} from './agentCommon';
import type {Api,Org} from './agentCommon';
import {AgentSystemDetail} from './AgentSystemDetail';
import {accountingLabel,componentLabel,discrepancyKindLabel,discrepancyNote,discrepancyStatusLabel,matchStateLabel,operationLabel,peripheralLabel,sourceLabel,suggestionStatusLabel} from './agentDiscoveredCommon';
import type {ComponentRow,Detail,Disc,InvSugg,SystemRow,Sugg} from './agentDiscoveredCommon';
import './agent.css';

const labels={
 ru:{title:'Обнаруженные устройства',hint:'Основной список — обнаруженные компьютеры и системы. Комплектующие показываются внутри карточки системы; технические наблюдения и периферия доступны отдельно. Принятие ПК на учёт создаёт его карточку и внутренние комплектующие как первичную инвентаризацию без складских движений.',
  systems:'Системы',components:'Периферия и наблюдения',issues:'Расхождения и предложения',
  org:'Организация',match:'Состояние',search:'Поиск по имени, хосту, инвентарному номеру или фактам',all:'Все',refresh:'Обновить',loading:'Загрузка…',retry:'Повторить',
  host:'Система',os:'ОС',lastSeen:'Последнее наблюдение',state:'Состояние учёта',asset:'Связанный актив',discrepancies:'Расхождения',actions:'Действия',open:'Открыть',
  linked:'Связано с карточкой',notAdopted:'Не принят',adopted:'Принят на учёт',candidate:'Кандидат',componentsCount:'комплектующих',peripheralsCount:'периферии',
  empty:'Обнаруженных систем нет',emptyHint:'Загрузите снимок агента или файл JSON; система появится как кандидат.',
  compEmpty:'Технических наблюдений нет',compClass:'Категория',classAll:'Все',classInternal:'Внутренние комплектующие',classPeripheral:'Периферия и самостоятельные устройства',
  kind:'Тип',component:'Комплектующая',matches:'Связь',noMatches:'Наблюдается',
  issuesEmpty:'Расхождений и предложений нет',discStatus:'Статус расхождения',openDisc:'Открыто',ackDisc:'Принято',ignDisc:'Игнорируется',
  acknowledge:'Принять к сведению',discIgnore:'Игнорировать',reopen:'Открыть снова',noDisc:'Расхождений нет',
  stockSuggestions:'Предложения склада',stockHint:'Подтверждение использует существующую транзакцию Inventory lifecycle и не меняет склад автоматически.',
  suggStatus:'Статус предложения',suggested:'Предложение',confirmed:'Подтверждено',rejected:'Отклонено',stale:'Устарело',confirmSugg:'Подтвердить',rejectSugg:'Отклонить',
  noSugg:'Предложений склада нет',noStockCandidate:'Нет подходящей складской позиции для подтверждения',serial:'Серийный номер',candidateStock:'Кандидат склада',quantity:'Остаток',
  invSuggestions:'Предложения сверки состава',invHint:'Подтверждение меняет учёт только после проверки через существующие операции Inventory lifecycle.',noInvSugg:'Предложений сверки нет',
  inventory:'Актив',source:'Источник',object:'Объект',noData:'—',prev:'Назад',next:'Далее',
  discSaved:'Расхождение обновлено',suggSaved:'Предложение обновлено',invSaved:'Предложение сверки обновлено',actionError:'Не удалось выполнить действие'},
 en:{title:'Discovered devices',hint:'The main list shows discovered computers and systems. Components are shown inside the system card; technical observations and peripherals remain available separately. Accepting a PC creates its card and internal components as primary inventory without stock movements.',
  systems:'Systems',components:'Peripherals and observations',issues:'Discrepancies and proposals',
  org:'Organization',match:'State',search:'Search name, host, inventory number or facts',all:'All',refresh:'Refresh',loading:'Loading…',retry:'Retry',
  host:'System',os:'OS',lastSeen:'Last seen',state:'Accounting state',asset:'Linked asset',discrepancies:'Discrepancies',actions:'Actions',open:'Open',
  linked:'Linked to card',notAdopted:'Not accepted',adopted:'Accepted',candidate:'Candidate',componentsCount:'components',peripheralsCount:'peripherals',
  empty:'No discovered systems',emptyHint:'Upload an agent or JSON file; the system appears as a candidate.',
  compEmpty:'No technical observations',compClass:'Category',classAll:'All',classInternal:'Internal components',classPeripheral:'Peripherals and standalone devices',
  kind:'Type',component:'Component',matches:'Link',noMatches:'Observed',
  issuesEmpty:'No discrepancies or proposals',discStatus:'Discrepancy status',openDisc:'Open',ackDisc:'Acknowledged',ignDisc:'Ignored',
  acknowledge:'Acknowledge',discIgnore:'Ignore',reopen:'Reopen',noDisc:'No discrepancies',
  stockSuggestions:'Stock suggestions',stockHint:'Confirmation reuses the existing Inventory lifecycle transaction and never changes stock automatically.',
  suggStatus:'Suggestion status',suggested:'Suggested',confirmed:'Confirmed',rejected:'Rejected',stale:'Stale',confirmSugg:'Confirm',rejectSugg:'Reject',
  noSugg:'No stock suggestions',noStockCandidate:'No matching stock item is available for confirmation',serial:'Serial number',candidateStock:'Stock candidate',quantity:'Balance',
  invSuggestions:'Composition reconciliation proposals',invHint:'Confirmation changes accounting only after checks through existing Inventory lifecycle operations.',noInvSugg:'No reconciliation proposals',
  inventory:'Asset',source:'Source',object:'Object',noData:'—',prev:'Previous',next:'Next',
  discSaved:'Discrepancy updated',suggSaved:'Suggestion updated',invSaved:'Reconciliation proposal updated',actionError:'Action failed'}
};

type View='systems'|'components'|'issues';

export function AgentDiscovered({api,orgs,lang,onSessionLost,initialId,onOpenAsset,onOpenAgent,onClearInitial}:{
 api:Api;orgs:Org[];lang:Lang;onSessionLost:()=>void;initialId?:string;
 onOpenAsset:(assetId:string,orgId:string)=>void;onOpenAgent?:(agentId:string)=>void;onClearInitial?:()=>void;
}){
 const t=labels[lang],ru=lang==='ru';
 const [view,setView]=useState<View>('systems');
 const [org,setOrg]=useState(''),[offset,setOffset]=useState(0),[refresh,setRefresh]=useState(0);
 const [match,setMatch]=useState(''),[query,setQuery]=useState('');
 const [rows,setRows]=useState<SystemRow[]>([]),[loading,setLoading]=useState(false),[error,setError]=useState<unknown>(null);
 const [classFilter,setClassFilter]=useState(''),[compQuery,setCompQuery]=useState(''),[compOffset,setCompOffset]=useState(0);
 const [compRows,setCompRows]=useState<ComponentRow[]>([]),[compLoading,setCompLoading]=useState(false),[compError,setCompError]=useState<unknown>(null);
 const [discStatus,setDiscStatus]=useState(''),[disc,setDisc]=useState<Disc[]>([]),[discLoading,setDiscLoading]=useState(false),[discError,setDiscError]=useState<unknown>(null);
 const [suggStatus,setSuggStatus]=useState(''),[sugg,setSugg]=useState<Sugg[]>([]),[suggLoading,setSuggLoading]=useState(false),[suggError,setSuggError]=useState<unknown>(null);
 const [invRows,setInvRows]=useState<InvSugg[]>([]),[invLoading,setInvLoading]=useState(false),[invError,setInvError]=useState<unknown>(null);
 const [issueNotice,setIssueNotice]=useState(''),[issueActionError,setIssueActionError]=useState<unknown>(null);
 const [openId,setOpenId]=useState(initialId||''),[detail,setDetail]=useState<Detail|null>(null),[detailLoading,setDetailLoading]=useState(false),[detailError,setDetailError]=useState<unknown>(null);

 async function loadDetail(id:string){
  setDetailLoading(true);setDetailError(null);
  try{const d=await api<Detail>('/agents/discovered/'+id);setDetail(d)}
  catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setDetailError(e)}
  finally{setDetailLoading(false)}
 }
 useEffect(()=>{if(openId)void loadDetail(openId)},[openId,api,onSessionLost,refresh]);
 useEffect(()=>{
  if(openId||view!=='systems')return;
  let alive=true;setLoading(true);setError(null);
  const p=new URLSearchParams();if(org)p.set('org_id',org);if(match)p.set('match_state',match);if(query.trim())p.set('q',query.trim());p.set('offset',String(offset));
  api<SystemRow[]>('/agents/discovered-systems?'+p.toString()).then(list=>{if(alive){setRows(list);setLoading(false)}})
   .catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setError(e);setLoading(false)});
  return()=>{alive=false};
 },[api,org,match,query,offset,refresh,view,openId,onSessionLost]);
 useEffect(()=>{
  if(openId||view!=='components')return;
  let alive=true;setCompLoading(true);setCompError(null);
  const p=new URLSearchParams();if(org)p.set('org_id',org);if(classFilter)p.set('class',classFilter);if(compQuery.trim())p.set('q',compQuery.trim());p.set('offset',String(compOffset));
  api<ComponentRow[]>('/agents/discovered-components?'+p.toString()).then(list=>{if(alive){setCompRows(list);setCompLoading(false)}})
   .catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setCompError(e);setCompLoading(false)});
  return()=>{alive=false};
 },[api,org,classFilter,compQuery,compOffset,refresh,view,openId,onSessionLost]);
 useEffect(()=>{
  if(openId||view!=='issues')return;
  let alive=true;setDiscLoading(true);setDiscError(null);setSuggLoading(true);setSuggError(null);setInvLoading(true);setInvError(null);
  const dp=new URLSearchParams();if(org)dp.set('org_id',org);if(discStatus)dp.set('status',discStatus);dp.set('offset','0');
  api<Disc[]>('/agents/discrepancies?'+dp.toString()).then(list=>{if(alive){setDisc(list);setDiscLoading(false)}})
   .catch(e=>{if(alive){if(errCode(e)==='unauthenticated'){onSessionLost();return}setDiscError(e);setDiscLoading(false)}});
  const sp=new URLSearchParams();if(org)sp.set('org_id',org);if(suggStatus)sp.set('status',suggStatus);sp.set('offset','0');
  api<Sugg[]>('/agents/stock-suggestions?'+sp.toString()).then(list=>{if(alive){setSugg(list);setSuggLoading(false)}})
   .catch(e=>{if(alive){if(errCode(e)==='unauthenticated'){onSessionLost();return}setSuggError(e);setSuggLoading(false)}});
  const ip=new URLSearchParams();if(org)ip.set('org_id',org);ip.set('offset','0');
  api<InvSugg[]>('/agents/inventory-suggestions?'+ip.toString()).then(list=>{if(alive){setInvRows(list);setInvLoading(false)}})
   .catch(e=>{if(alive){if(errCode(e)==='unauthenticated'){onSessionLost();return}setInvError(e);setInvLoading(false)}});
  return()=>{alive=false};
 },[api,org,discStatus,suggStatus,refresh,view,openId,onSessionLost]);
 function openDetail(id:string){setOpenId(id);setDetail(null);setRefresh(x=>x+1)}
 function backToList(){setOpenId('');setDetail(null);setDetailError(null);if(initialId)onClearInitial?.();setRefresh(x=>x+1)}
 async function reloadDetail(){if(openId)await loadDetail(openId);setRefresh(x=>x+1)}
 async function resolveDisc(d:Disc,action:'acknowledge'|'ignore'|'open'){
  setIssueActionError(null);setIssueNotice('');
  try{await api('/agents/discrepancies/'+d.id+'/resolve',{action,version:d.version,request_key:newKey()});setIssueNotice(t.discSaved);setRefresh(x=>x+1)}
  catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setIssueActionError(e)}
 }
 async function resolveSugg(g:Sugg,action:'confirm'|'reject'){
  setIssueActionError(null);setIssueNotice('');
  try{await api('/agents/stock-suggestions/'+g.id+'/resolve',{action,version:g.version,request_key:newKey()});setIssueNotice(t.suggSaved);setRefresh(x=>x+1)}
  catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setIssueActionError(e);setRefresh(x=>x+1)}
 }
 async function resolveInv(g:InvSugg,action:'confirm'|'reject'){
  setIssueActionError(null);setIssueNotice('');
  try{await api('/agents/inventory-suggestions/'+g.id+'/resolve',{action,version:g.version,request_key:newKey()});setIssueNotice(t.invSaved);setRefresh(x=>x+1)}
  catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setIssueActionError(e);setRefresh(x=>x+1)}
 }
 const switchView=(v:View)=>{setView(v);setOffset(0);setCompOffset(0);setIssueNotice('');setIssueActionError(null)};
 const pager=(offsetValue:number,count:number,setter:(n:number)=>void,disabled:boolean)=><div className="agent-pager">
  <button type="button" disabled={!offsetValue||disabled} onClick={()=>setter(Math.max(0,offsetValue-100))}>{t.prev}</button>
  <button type="button" disabled={count<100||disabled} onClick={()=>setter(offsetValue+100)}>{t.next}</button>
 </div>;
 if(openId)return <AgentSystemDetail api={api} orgs={orgs} lang={lang} detail={detail} loading={detailLoading} error={detailError}
  onRetry={()=>void loadDetail(openId)} onBack={backToList} onOpenAsset={onOpenAsset} onOpenAgent={onOpenAgent}
  onSessionLost={onSessionLost} onRefresh={()=>void reloadDetail()}/>;
 return <div className="agents-page agent-discovered">
  <div className="agent-page-head"><div><h1>{t.title}</h1></div><button id="agent-discovered-refresh" onClick={()=>setRefresh(x=>x+1)} disabled={loading||compLoading}>{t.refresh}</button></div>
  <p className="agent-hint">{t.hint}</p>
  <div className="agent-tabs" role="tablist" aria-label={t.title}>
   <button type="button" id="agent-view-systems" role="tab" aria-selected={view==='systems'} onClick={()=>switchView('systems')}>{t.systems}</button>
   <button type="button" id="agent-view-components" role="tab" aria-selected={view==='components'} onClick={()=>switchView('components')}>{t.components}</button>
   <button type="button" id="agent-view-issues" role="tab" aria-selected={view==='issues'} onClick={()=>switchView('issues')}>{t.issues}</button>
  </div>
  {view==='systems'&&<>
   <div className="agent-filters" role="search" aria-label={t.title}>
    <OrgFilter id="agent-discovered-f-org" orgs={orgs} value={org} lang={lang} onChange={v=>{setOrg(v);setOffset(0)}}/>
    <label className="agent-field"><span>{t.match}</span><select id="agent-discovered-f-match" value={match} onChange={e=>{setMatch(e.target.value);setOffset(0)}}>
     <option value="">{t.all}</option><option value="unmatched">{matchStateLabel('unmatched',lang)}</option><option value="matched">{matchStateLabel('matched',lang)}</option>
     <option value="ambiguous">{matchStateLabel('ambiguous',lang)}</option><option value="conflict">{matchStateLabel('conflict',lang)}</option><option value="ignored">{matchStateLabel('ignored',lang)}</option>
    </select></label>
    <label className="agent-field agent-query"><span>{t.search}</span><input id="agent-discovered-f-q" type="search" maxLength={255} value={query} onChange={e=>{setQuery(e.target.value);setOffset(0)}}/></label>
   </div>
   {error?<div className="agent-state" role="alert"><p className="error">{errText(error,lang)}</p><button id="agent-discovered-retry" onClick={()=>setRefresh(x=>x+1)}>{t.retry}</button></div>
    :loading&&!rows.length?<div className="agent-state" role="status">{t.loading}</div>
    :!rows.length?<div className="agent-state agent-empty"><h2>{t.empty}</h2><p className="muted">{t.emptyHint}</p></div>
    :<div className="panel agent-table-wrap">
     <table id="agent-discovered-table" className="agent-table agent-desktop-table agent-systems-table" aria-label={t.title}><thead><tr>
      <th scope="col">{t.host}</th><th scope="col">{t.org}</th><th scope="col">{t.os}</th><th scope="col">{t.lastSeen}</th>
      <th scope="col">{t.state}</th><th scope="col">{t.asset}</th><th scope="col">{t.discrepancies}</th><th scope="col">{t.actions}</th></tr></thead>
      <tbody>{rows.map(r=><tr key={r.id} data-system-id={r.id}>
       <td><button className="agent-link" onClick={()=>openDetail(r.id)}>{r.hostname||r.model||t.candidate}</button>
        <div className="agent-sub">{r.manufacturer&&r.model?`${r.manufacturer} ${r.model}`:r.model||''}{r.manufacturer&&r.model?' · ':''}{r.component_count} {t.componentsCount}{r.peripheral_count?` · ${r.peripheral_count} ${t.peripheralsCount}`:''}</div></td>
       <td>{orgById(orgs,r.org_id)?.name||r.org_id}</td>
       <td>{r.os||'—'}{r.os_version?` · ${r.os_version}`:''}</td>
       <td>{fmtDate(r.last_seen_at,lang)}</td>
       <td><div className="agent-row-actions"><Pill state={r.match_state} label={r.linked_asset?t.linked:r.primary_adopted?t.adopted:matchStateLabel(r.match_state,lang)}/>{r.linked_asset?.accounting&&<span className="muted">{accountingLabel(r.linked_asset.accounting,lang)}</span>}</div></td>
       <td>{r.linked_asset?<button className="agent-link" onClick={()=>onOpenAsset(r.linked_asset!.id,r.org_id)}>{r.linked_asset.name}</button>:<span className="muted">{r.primary_adopted?t.adopted:t.notAdopted}</span>}
        {r.linked_asset?.inventory_number&&<div className="agent-sub">{r.linked_asset.inventory_number}</div>}</td>
       <td>{r.discrepancy_count?<span className={r.open_discrepancy_count?'error':''}>{r.open_discrepancy_count?`${t.openDisc}: ${r.open_discrepancy_count}`:`${r.discrepancy_count}`}</span>:t.noData}</td>
       <td className="agent-cell-actions"><button className="secondary" data-discovered-open={r.id} onClick={()=>openDetail(r.id)}>{r.linked_asset?t.open:t.open}</button></td>
      </tr>)}</tbody></table>
     <div className="agent-mobile-list">{rows.map(r=><article key={r.id} className="agent-mobile-card" data-system-id={r.id}>
      <button className="agent-link" onClick={()=>openDetail(r.id)}>{r.hostname||r.model||t.candidate}</button>
      <div className="muted">{orgById(orgs,r.org_id)?.name||r.org_id} · {r.os||'—'}</div>
      <div className="agent-mobile-meta"><Pill state={r.match_state} label={r.linked_asset?t.linked:r.primary_adopted?t.adopted:matchStateLabel(r.match_state,lang)}/><span>{fmtDate(r.last_seen_at,lang)}</span>{r.linked_asset&&<span>{r.linked_asset.name}</span>}{r.discrepancy_count>0&&<span className={r.open_discrepancy_count?'error':''}>{t.discrepancies}: {r.open_discrepancy_count||r.discrepancy_count}</span>}</div>
      <button className="secondary" onClick={()=>openDetail(r.id)}>{t.open}</button>
     </article>)}</div>
    </div>}
   {pager(offset,rows.length,setOffset,loading)}
  </>}
  {view==='components'&&<>
   <div className="agent-filters" role="search" aria-label={t.components}>
    <OrgFilter id="agent-components-f-org" orgs={orgs} value={org} lang={lang} onChange={v=>{setOrg(v);setCompOffset(0)}}/>
    <label className="agent-field"><span>{t.compClass}</span><select id="agent-components-class" value={classFilter} onChange={e=>{setClassFilter(e.target.value);setCompOffset(0)}}>
     <option value="">{t.classAll}</option><option value="internal">{t.classInternal}</option><option value="peripheral">{t.classPeripheral}</option></select></label>
    <label className="agent-field agent-query"><span>{t.search}</span><input id="agent-components-q" type="search" maxLength={255} value={compQuery} onChange={e=>{setCompQuery(e.target.value);setCompOffset(0)}}/></label>
   </div>
   {compError?<div className="agent-state" role="alert"><p className="error">{errText(compError,lang)}</p><button onClick={()=>setRefresh(x=>x+1)}>{t.retry}</button></div>
    :compLoading&&!compRows.length?<div className="agent-state" role="status">{t.loading}</div>
    :!compRows.length?<div className="agent-state agent-empty"><h2>{t.compEmpty}</h2></div>
    :<div className="panel agent-table-wrap">
     <table className="agent-table agent-desktop-table" aria-label={t.components}><thead><tr><th scope="col">{t.host}</th><th scope="col">{t.org}</th><th scope="col">{t.kind}</th><th scope="col">{t.component}</th><th scope="col">{t.match}</th><th scope="col">{t.lastSeen}</th><th scope="col"/></tr></thead>
      <tbody>{compRows.map(c=><tr key={c.id} data-component-id={c.id}>
       <td><button className="agent-link" onClick={()=>openDetail(c.id)}>{c.hostname||t.noData}</button></td>
       <td>{orgById(orgs,c.org_id)?.name||c.org_id}</td>
       <td>{c.class==='peripheral'?peripheralLabel(c.peripheral_kind,lang):componentLabel(String(c.facts?.component||''),lang)}</td>
       <td>{String(c.facts?.model||c.facts?.name||c.facts?.component||t.noData)}</td>
       <td>{c.linked_asset?<>{t.linked}: {c.linked_asset.name}</>:matchStateLabel(c.match_state,lang)}</td>
       <td>{fmtDate(c.last_seen_at,lang)}</td>
       <td className="agent-cell-actions"><button className="secondary" onClick={()=>openDetail(c.id)}>{t.open}</button></td>
      </tr>)}</tbody></table>
     <div className="agent-mobile-list">{compRows.map(c=><article key={c.id} className="agent-mobile-card" data-component-id={c.id}>
      <button className="agent-link" onClick={()=>openDetail(c.id)}>{String(c.facts?.model||c.facts?.name||componentLabel(String(c.facts?.component||''),lang))}</button>
      <div className="muted">{c.hostname} · {orgById(orgs,c.org_id)?.name||c.org_id}</div>
      <div className="agent-mobile-meta"><Pill state={c.match_state} label={c.class==='peripheral'?peripheralLabel(c.peripheral_kind,lang):componentLabel(String(c.facts?.component||''),lang)}/><span>{fmtDate(c.last_seen_at,lang)}</span></div>
      <button className="secondary" onClick={()=>openDetail(c.id)}>{t.open}</button>
     </article>)}</div>
    </div>}
   {pager(compOffset,compRows.length,setCompOffset,compLoading)}
  </>}
  {view==='issues'&&<>
   <div className="agent-filters" role="search" aria-label={t.issues}>
    <OrgFilter id="agent-issues-f-org" orgs={orgs} value={org} lang={lang} onChange={v=>{setOrg(v)}}/>
    <label className="agent-field"><span>{t.discStatus}</span><select id="agent-discovered-disc-status" value={discStatus} onChange={e=>setDiscStatus(e.target.value)}>
     <option value="">{t.all}</option><option value="open">{t.openDisc}</option><option value="acknowledged">{t.ackDisc}</option><option value="ignored">{t.ignDisc}</option></select></label>
    <label className="agent-field"><span>{t.suggStatus}</span><select id="agent-discovered-sugg-status" value={suggStatus} onChange={e=>setSuggStatus(e.target.value)}>
     <option value="">{t.all}</option><option value="suggested">{t.suggested}</option><option value="confirmed">{t.confirmed}</option><option value="rejected">{t.rejected}</option><option value="stale">{t.stale}</option></select></label>
   </div>
   {!!issueActionError&&<p className="error" role="alert">{errText(issueActionError,lang)}</p>}
   {!!issueNotice&&<p className="notice" role="status">{issueNotice}</p>}
   <section className="panel padded" aria-labelledby="agent-disc-heading"><h2 id="agent-disc-heading">{t.discrepancies}</h2>
    {discError?<p className="error" role="alert">{errText(discError,lang)}</p>:discLoading&&!disc.length?<p role="status">{t.loading}</p>:!disc.length?<p className="muted">{t.noDisc}</p>:
     <div className="agent-list">{disc.map(d=>{const admin=isWriter(orgById(orgs,d.org_id));return <div className="agent-list-item" key={d.id} data-discrepancy-id={d.id}>
      <div><strong>{discrepancyKindLabel(d.kind,lang)}</strong>{d.component?` · ${componentLabel(d.component,lang)}`:''}{d.hostname?` · ${d.hostname}`:''}{discrepancyNote(d,lang)&&<div className="agent-sub" data-discrepancy-note={d.id}>{discrepancyNote(d,lang)}</div>}<div className="agent-sub"><Pill state={d.status} label={discrepancyStatusLabel(d.status,lang)}/>{d.asset_name?` · ${d.asset_name}`:''}</div></div>
      {admin&&<div className="agent-row-actions">{d.status==='open'&&<><button type="button" data-discrepancy-action="acknowledge" data-discrepancy-id={d.id} onClick={()=>void resolveDisc(d,'acknowledge')}>{t.acknowledge}</button><button type="button" data-discrepancy-action="ignore" data-discrepancy-id={d.id} onClick={()=>void resolveDisc(d,'ignore')}>{t.discIgnore}</button></>}{d.status!=='open'&&<button type="button" data-discrepancy-action="open" data-discrepancy-id={d.id} onClick={()=>void resolveDisc(d,'open')}>{t.reopen}</button>}</div>}
     </div>})}</div>}
   </section>
   <section className="panel padded" aria-labelledby="agent-sugg-heading"><h2 id="agent-sugg-heading">{t.stockSuggestions}</h2><p className="agent-hint">{t.stockHint}</p>
    {suggError?<p className="error" role="alert">{errText(suggError,lang)}</p>:suggLoading&&!sugg.length?<p role="status">{t.loading}</p>:!sugg.length?<p className="muted">{t.noSugg}</p>:
     <div className="agent-list">{sugg.map(g=>{const admin=isWriter(orgById(orgs,g.org_id));const canConfirm=!!g.candidate_stock_item_id;return <div className="agent-list-item" key={g.id} data-stock-suggestion-id={g.id}>
      <div><strong className="agent-mono">{g.serial_normalized}</strong> <span className="muted">· {t.candidateStock}: {g.candidate_stock_item_name||'—'} · {t.quantity}: {g.candidate_quantity??'—'}</span><div className="agent-sub"><Pill state={g.status} label={suggestionStatusLabel(g.status,lang)}/>{g.hostname?` · ${g.hostname}`:''}{g.component?` · ${componentLabel(g.component,lang)}`:''}</div></div>
      {admin&&g.status==='suggested'&&<div className="agent-row-actions"><button type="button" data-suggestion-action="confirm" data-stock-suggestion-id={g.id} disabled={!canConfirm} title={!canConfirm?t.noStockCandidate:undefined} onClick={()=>void resolveSugg(g,'confirm')}>{t.confirmSugg}</button><button type="button" data-suggestion-action="reject" data-stock-suggestion-id={g.id} onClick={()=>void resolveSugg(g,'reject')}>{t.rejectSugg}</button></div>}
     </div>})}</div>}
   </section>
   <section className="panel padded" aria-labelledby="agent-invsugg-heading"><h2 id="agent-invsugg-heading">{t.invSuggestions}</h2><p className="agent-hint">{t.invHint}</p>
    {invError?<p className="error" role="alert">{errText(invError,lang)}</p>:invLoading&&!invRows.length?<p role="status">{t.loading}</p>:!invRows.length?<p className="muted">{t.noInvSugg}</p>:
     <div className="agent-list">{invRows.map(g=>{const admin=isWriter(orgById(orgs,g.org_id));return <div className="agent-list-item" key={g.id} data-inventory-suggestion-id={g.id}>
      <div><strong>{operationLabel(g.operation,lang)}</strong>{g.asset_name?` · ${t.inventory}: ${g.asset_name}`:''}{g.source_host_name?` · ${g.source_host_name} →`:''}{g.target_host_name?` ${g.target_host_name}`:''}<div className="agent-sub"><Pill state={g.status} label={suggestionStatusLabel(g.status,lang)}/>{g.hostname?` · ${g.hostname}`:''}</div></div>
      {admin&&g.status==='suggested'&&<div className="agent-row-actions"><button type="button" data-inv-confirm={g.id} onClick={()=>void resolveInv(g,'confirm')}>{t.confirmSugg}</button><button type="button" data-inv-reject={g.id} onClick={()=>void resolveInv(g,'reject')}>{t.rejectSugg}</button></div>}
     </div>})}</div>}
   </section>
  </>}
 </div>;
}
