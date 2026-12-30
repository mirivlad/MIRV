import {useState} from 'react';
import type {Lang} from './i18n';
import {errCode,errText,fmtDate,isWriter,newKey,orgById,Pill} from './agentCommon';
import type {Api,Org} from './agentCommon';
import {AgentAdoptionForm} from './AgentAdoptionForm';
import {accountingLabel,componentLabel,componentSubtitle,componentTitle,discrepancyKindLabel,discrepancyNote,discrepancyStatusLabel,matchStateLabel,operationLabel,peripheralLabel,suggestionStatusLabel,sourceLabel} from './agentDiscoveredCommon';
import type {Component,Detail,Disc,InvSugg,Sugg} from './agentDiscoveredCommon';

const labels={
 ru:{back:'К списку систем',loading:'Загрузка карточки…',retry:'Повторить',notFound:'Обнаруженная система недоступна',source:'Источник',agent:'Агент',lastSeen:'Последнее наблюдение',snapshot:'Снимок',
  openAsset:'Открыть карточку актива',accept:'Принять на учёт',linkExisting:'Привязать к существующей карточке',ignore:'Не учитывать',unlink:'Отменить привязку',
  openAgent:'Карточка агента',linkedAsset:'Связанный актив',inventoryNumber:'Инв. №',serial:'S/N',accounting:'Учёт',employee:'Сотрудник',location:'Помещение',department:'Подразделение',
  configuration:'Конфигурация ПК',motherboard:'Системная плата',cpu:'Процессор',memory:'Оперативная память',disks:'Накопители',gpus:'Видеоадаптеры',nics:'Физические сетевые адаптеры',chassis:'Корпус',otherComponents:'Прочие комплектующие',
  totalMemory:'Всего памяти (установлено)',osMemory:'Доступно ОС (MemTotal)',memoryModules:'Модули памяти',memoryUnknown:'Неизвестно',memoryUnavailable:'Детали модулей памяти недоступны: SMBIOS не прочитан или модули не указаны. Показан доступный ОС объём памяти, если он известен.',
  noComponents:'Комплектующие не обнаружены',peripherals:'Подключённая периферия',noPeripherals:'Подключённая периферия не обнаружена',observed:'Наблюдается',linkedCard:'Учтено карточкой',possibleCard:'Возможная карточка',
  discrepancies:'Расхождения',noDiscrepancies:'Расхождений по этому ПК нет',resolveAck:'Принять к сведению',resolveIgnore:'Игнорировать',resolveOpen:'Открыть снова',
  reconciliation:'Предложения сверки состава',noReconciliation:'Предложений сверки нет',confirmSugg:'Подтвердить',rejectSugg:'Отклонить',
  stockSuggestions:'Предложения склада',noStockSuggestions:'Предложений склада нет',stockCandidate:'Кандидат склада',quantity:'Остаток',
  technical:'Технические идентификаторы и сырые данные',identifiers:'Идентификаторы',strongID:'Сильный',weakID:'Слабый',matches:'Сопоставления',candidates:'Возможные карточки',facts:'Сырые факты',
  noMatches:'Связей с активами нет',noCandidates:'Подходящих карточек нет',version:'Версия',state:'Состояние',adopted:'Принят на учёт',
  warningWeak:'Нет сильных идентификаторов (серийного номера или UUID). Принятие выполняется вручную; привязка сохранится к агенту и наблюдению.',
  warningConflict:'Сильные идентификаторы конфликтуют или неоднозначны. Требуется ручное решение; автоматическое объединение и обход конфликта не выполняются.',
  warningMatched:'Найдена существующая карточка по сильному идентификатору. Используйте привязку к существующей карточке.',actionError:'Не удалось выполнить действие',noticeSaved:'Изменения сохранены',
  confirmUnlink:'Отменить связь с активом? Карточка актива и её история сохранятся.',yes:'Да',no:'Нет',yesDelete:'Да',cancel:'Отмена',detailsUnknown:'—',
  physicalNicsInfo:'Виртуальные интерфейсы (veth, docker0, br-*, loopback) не входят в материальный состав и сохранены в техническом снимке.'},
 en:{back:'Back to systems',loading:'Loading card…',retry:'Retry',notFound:'Discovered system unavailable',source:'Source',agent:'Agent',lastSeen:'Last seen',snapshot:'Snapshot',
  openAsset:'Open asset card',accept:'Accept into accounting',linkExisting:'Link to existing card',ignore:'Ignore',unlink:'Unlink',
  openAgent:'Agent card',linkedAsset:'Linked asset',inventoryNumber:'Inv. no.',serial:'Serial',accounting:'Accounting',employee:'Employee',location:'Location',department:'Department',
  configuration:'PC configuration',motherboard:'Motherboard',cpu:'Processor',memory:'Memory',disks:'Storage',gpus:'Graphics adapters',nics:'Physical network adapters',chassis:'Chassis',otherComponents:'Other components',
  totalMemory:'Total memory (installed)',osMemory:'OS available memory (MemTotal)',memoryModules:'Memory modules',memoryUnknown:'Unknown',memoryUnavailable:'Module details are unavailable: SMBIOS data was not read or modules were not reported. The OS-available total is shown when known.',
  noComponents:'No components discovered',peripherals:'Connected peripherals',noPeripherals:'No connected peripherals discovered',observed:'Observed',linkedCard:'Accounted as card',possibleCard:'Possible card',
  discrepancies:'Discrepancies',noDiscrepancies:'No discrepancies for this PC',resolveAck:'Acknowledge',resolveIgnore:'Ignore',resolveOpen:'Reopen',
  reconciliation:'Composition reconciliation proposals',noReconciliation:'No reconciliation proposals',confirmSugg:'Confirm',rejectSugg:'Reject',
  stockSuggestions:'Stock suggestions',noStockSuggestions:'No stock suggestions',stockCandidate:'Stock candidate',quantity:'Balance',
  technical:'Technical identifiers and raw data',identifiers:'Identifiers',strongID:'Strong',weakID:'Weak',matches:'Matches',candidates:'Possible cards',facts:'Raw facts',
  noMatches:'No asset links',noCandidates:'No suitable cards',version:'Version',state:'State',adopted:'Adopted',
  warningWeak:'No strong identifiers (serial number or UUID). Acceptance is explicit; the binding remains attached to the agent and observation.',
  warningConflict:'Strong identifiers conflict or are ambiguous. A manual decision is required; no automatic merge or conflict bypass is performed.',
  warningMatched:'An existing card matches a strong identifier. Use linking to the existing card.',actionError:'Action failed',noticeSaved:'Changes saved',
  confirmUnlink:'Unlink this asset? The asset card and its history are preserved.',yes:'Yes',no:'No',yesDelete:'Yes',cancel:'Cancel',detailsUnknown:'—',
  physicalNicsInfo:'Virtual interfaces (veth, docker0, br-*, loopback) are excluded from material composition and preserved in the technical snapshot.'}
};

function fmtSize(value:unknown,lang:Lang):string{
 const n=typeof value==='number'?value:Number(value);if(!Number.isFinite(n)||n<=0)return '—';
 const units=lang==='ru'?['Б','КБ','МБ','ГБ','ТБ']:['B','KB','MB','GB','TB'];let v=n,i=0;
 while(v>=1024&&i<units.length-1){v/=1024;i++}
 return (i===0?String(Math.round(v)):v.toLocaleString(lang==='ru'?'ru-RU':'en-US',{maximumFractionDigits:1}))+' '+units[i];
}

function usableComponent(c:Component):boolean{
 const f=c.facts||{},kind=String(f.component||'');
 if(kind==='chassis')return Boolean(f.manufacturer||f.vendor||f.serial_number||f.asset_tag||f.type);
 return true;
}

export function AgentSystemDetail({api,orgs,lang,detail,loading,error,onRetry,onBack,onOpenAsset,onOpenAgent,onSessionLost,onRefresh}:{
 api:Api;orgs:Org[];lang:Lang;detail:Detail|null;loading:boolean;error:unknown;onRetry:()=>void;onBack:()=>void;
 onOpenAsset:(assetId:string,orgId:string)=>void;onOpenAgent?:(agentId:string)=>void;onSessionLost:()=>void;onRefresh:()=>void;
}){
 const t=labels[lang],ru=lang==='ru';
 const [busy,setBusy]=useState(false),[actionError,setActionError]=useState<unknown>(null),[notice,setNotice]=useState('');
 const [adoptMode,setAdoptMode]=useState<'create'|'link'|null>(null);
 const writer=isWriter(orgById(orgs,detail?.org_id));
 async function run(path:string,body:object,okText?:string){
  if(busy)return;setBusy(true);setActionError(null);setNotice('');
  try{await api(path,{...body,request_key:newKey()});if(okText)setNotice(okText);onRefresh()}
  catch(e){if(errCode(e)==='unauthenticated'){onSessionLost();return}setActionError(e)}
  finally{setBusy(false)}
 }
 async function matchAction(action:'ignore'|'unlink'){
  if(!detail)return;
  if(action==='unlink'&&!window.confirm(t.confirmUnlink))return;
  await run('/agents/discovered/'+detail.id+'/match',{action,version:detail.version},t.noticeSaved);
 }
 async function resolveDisc(d:Disc,action:'acknowledge'|'ignore'|'open'){
  await run('/agents/discrepancies/'+d.id+'/resolve',{action,version:d.version},t.noticeSaved);
 }
 async function resolveSugg(g:InvSugg,action:'confirm'|'reject'){
  await run('/agents/inventory-suggestions/'+g.id+'/resolve',{action,version:g.version},t.noticeSaved);
 }
 async function resolveStock(g:Sugg,action:'confirm'|'reject'){
  await run('/agents/stock-suggestions/'+g.id+'/resolve',{action,version:g.version},t.noticeSaved);
 }
 if(loading&&!detail)return <div className="agents-page agent-detail-page"><button className="agent-back" onClick={onBack}>← {t.back}</button><div className="agent-state" role="status">{t.loading}</div></div>;
 if(!detail)return <div className="agents-page agent-detail-page"><button className="agent-back" onClick={onBack}>← {t.back}</button><div className="agent-state" role="alert"><p className="error">{error?errText(error,lang):t.notFound}</p><button onClick={onRetry}>{t.retry}</button></div></div>;
 const org=orgById(orgs,detail.org_id);
 const isSystem=detail.entity_kind==='system';
 const internal=(detail.components||[]).filter(c=>c.class==='internal'&&usableComponent(c));
 const peripherals=(detail.components||[]).filter(c=>c.class==='peripheral');
 const byKind=(kind:string)=>internal.filter(c=>String(c.facts?.component||'')===kind);
 const extraKinds=['baseboard','cpu','memory_module','disk','gpu','nic','chassis'];
 const others=internal.filter(c=>!extraKinds.includes(String(c.facts?.component||'')));
 const linked=detail.linked_asset;
 const stockSuggestions=(detail as Detail&{context_stock_suggestions?:Sugg[]}).context_stock_suggestions||detail.stock_suggestions||[];
 const renderComp=(c:Component)=><li key={c.id} className="agent-config-item" data-component-id={c.id}>
  <div><strong>{componentTitle(c,lang)}</strong>{componentSubtitle(c,lang)&&<div className="agent-sub">{componentSubtitle(c,lang)}</div>}</div>
  <Pill state={c.manual_action==='ignored'||c.match_state==='ignored'?'pending':c.match_state} label={c.manual_action==='ignored'||c.match_state==='ignored'?t.observed:matchStateLabel(c.match_state,lang)}/>
 </li>;
 const memoryTotalRaw=detail.facts?.memory_total_bytes;
 const memoryTotal=typeof memoryTotalRaw==='number'?memoryTotalRaw:Number(memoryTotalRaw);
 const memoryTotalKnown=Number.isFinite(memoryTotal)&&memoryTotal>0;
 const modules=byKind('memory_module');
 const moduleSizes=modules.map(m=>Number(m.facts?.size_bytes));
 const modulesTotalKnown=moduleSizes.length>0&&moduleSizes.every(n=>Number.isFinite(n)&&n>0);
 const installedMemory=modulesTotalKnown?moduleSizes.reduce((a,b)=>a+b,0):null;
 return <div className="agents-page agent-detail-page">
  <button className="agent-back" id="agent-detail-back" onClick={onBack}>← {t.back}</button>
  <div className="agent-page-head"><div><h1>{detail.hostname||detail.facts?.hostname as string||t.detailsUnknown}</h1>
   <div className="agent-card-meta"><Pill state={detail.match_state} label={matchStateLabel(detail.match_state,lang)}/><span>{org?.name||detail.org_id}</span>
    <span>{detail.facts?.os?String(detail.facts.os):'—'}{detail.facts?.version?` · ${detail.facts.version}`:''}</span><span>{detail.facts?.arch?String(detail.facts.arch):''}</span>
    {detail.primary_adopted&&<span className="agent-pill" data-state="matched">{t.adopted}</span>}</div>
  </div></div>
  <div className="agent-detail-actions panel padded">
   {isSystem&&<>
    {linked?<button type="button" id="agent-open-asset" className="primary" onClick={()=>onOpenAsset(linked.id,detail.org_id)}>{t.openAsset}</button>
     :writer&&<><button type="button" id="agent-accept-pc" className="primary" onClick={()=>setAdoptMode('create')}>{t.accept}</button>
      <button type="button" id="agent-link-existing" onClick={()=>setAdoptMode('link')}>{t.linkExisting}</button></>}
    {writer&&!linked&&<button type="button" id="agent-detail-ignore" disabled={busy} onClick={()=>void matchAction('ignore')}>{t.ignore}</button>}
    {writer&&linked&&<button type="button" id="agent-detail-unlink" disabled={busy} onClick={()=>void matchAction('unlink')}>{t.unlink}</button>}
    {detail.agent_id&&onOpenAgent&&<button type="button" id="agent-detail-open-agent" onClick={()=>onOpenAgent(detail.agent_id!)}>{t.openAgent}</button>}
   </>}
   {!writer&&<span className="muted">{ru?'Только чтение':'Read only'}</span>}
  </div>
  {!!actionError&&<p className="error" role="alert" id="agent-detail-action-error">{errText(actionError,lang)}</p>}
  {!!notice&&<p className="notice" role="status" id="agent-detail-notice">{notice}</p>}
  {isSystem&&adoptMode&&<AgentAdoptionForm key={adoptMode} api={api} orgs={orgs} lang={lang} detail={detail} mode={adoptMode} onSessionLost={onSessionLost}
   onCancel={()=>setAdoptMode(null)} onAdopted={(assetId,orgId)=>{setAdoptMode(null);onOpenAsset(assetId,orgId)}}/>}
  {isSystem&&!linked&&!detail.has_strong_id&&<p className="agent-warning" role="status" id="agent-detail-weak-warning">{t.warningWeak}</p>}
  {isSystem&&detail.strong_state==='matched'&&!linked&&<p className="agent-warning" role="alert">{t.warningMatched}</p>}
  {isSystem&&['ambiguous','conflict'].includes(detail.strong_state||'')&&<p className="agent-warning" role="alert">{t.warningConflict}</p>}
  <div className="agent-detail-grid">
   <section className="panel padded agent-detail-facts"><h2>{t.state}</h2><dl className="agent-facts">
    <dt>{t.source}</dt><dd>{sourceLabel(detail.source,lang)}</dd>
    <dt>{t.lastSeen}</dt><dd>{fmtDate(detail.last_seen_at,lang)}</dd>
    <dt>{detail.agent?.hostname?t.agent:(ru?'Агент':'Agent')}</dt><dd>{detail.agent?.hostname||'—'}{detail.agent?.os?` · ${detail.agent.os} ${detail.agent.arch||''}`:''}</dd>
    <dt>{t.snapshot}</dt><dd>{detail.snapshot_sample_id?<code className="agent-mono">{detail.snapshot_sample_id}</code>:'—'}{detail.snapshot_received_at?` · ${fmtDate(detail.snapshot_received_at,lang)}`:''}</dd>
    {typeof detail.facts?.manufacturer==='string'&&detail.facts.manufacturer&&<><dt>{ru?'Производитель':'Manufacturer'}</dt><dd>{detail.facts.manufacturer}</dd></>}
    {typeof detail.facts?.model==='string'&&detail.facts.model&&<><dt>{ru?'Модель':'Model'}</dt><dd>{detail.facts.model}</dd></>}
    <dt>{t.version}</dt><dd>{detail.version}</dd>
    {linked&&<><dt>{t.linkedAsset}</dt><dd><button type="button" className="agent-link" onClick={()=>onOpenAsset(linked.id,detail.org_id)}>{linked.name}</button>{linked.inventory_number?` · ${linked.inventory_number}`:''} · {accountingLabel(linked.accounting,lang)}</dd></>}
    {linked?.user_name&&<><dt>{t.employee}</dt><dd>{linked.user_name}</dd></>}
    {linked?.department_name&&<><dt>{t.department}</dt><dd>{linked.department_name}</dd></>}
    {linked?.location_name&&<><dt>{t.location}</dt><dd>{linked.location_name}</dd></>}
   </dl></section>
   <section className="panel padded agent-configuration"><h2>{t.configuration}</h2>
    <div className="agent-config-groups">
     {isSystem&&<div data-memory-section><h3>{t.memory}</h3>
      <p><strong>{t.totalMemory}:</strong> {installedMemory!==null?fmtSize(installedMemory,lang):t.memoryUnknown}</p>
      <p><strong>{t.osMemory}:</strong> {memoryTotalKnown?fmtSize(memoryTotal,lang):t.memoryUnknown}</p>
      {modules.length>0?<ul className="agent-config-list">{modules.map(renderComp)}</ul>:<p className="muted">{t.memoryUnavailable}</p>}
     </div>}
     {byKind('baseboard').length>0&&<div><h3>{t.motherboard}</h3><ul className="agent-config-list">{byKind('baseboard').map(renderComp)}</ul></div>}
     {byKind('cpu').length>0&&<div><h3>{t.cpu}</h3><ul className="agent-config-list">{byKind('cpu').map(renderComp)}</ul></div>}
     {byKind('disk').length>0&&<div><h3>{t.disks}</h3><ul className="agent-config-list">{byKind('disk').map(renderComp)}</ul></div>}
     {byKind('gpu').length>0&&<div><h3>{t.gpus}</h3><ul className="agent-config-list">{byKind('gpu').map(renderComp)}</ul></div>}
     {byKind('nic').length>0&&<div><h3>{t.nics}</h3><ul className="agent-config-list">{byKind('nic').map(renderComp)}</ul><p className="muted agent-hint">{t.physicalNicsInfo}</p></div>}
     {byKind('chassis').length>0&&<div><h3>{t.chassis}</h3><ul className="agent-config-list">{byKind('chassis').map(renderComp)}</ul></div>}
     {others.length>0&&<div><h3>{t.otherComponents}</h3><ul className="agent-config-list">{others.map(renderComp)}</ul></div>}
     {internal.filter(c=>String(c.facts?.component||'')!=='memory_module').length===0&&<p className="muted">{t.noComponents}</p>}
    </div>
   </section>
  </div>
  {isSystem&&<section className="panel padded agent-peripherals-section"><h2>{t.peripherals}</h2>
   {peripherals.length===0?<p className="muted">{t.noPeripherals}</p>:<ul className="agent-preview-list">
    {peripherals.map(p=>{
     const linkedCard=p.matches?.[0]?.asset_name||'';
     const possibleCard=!linkedCard?p.candidates?.[0]?.name||'':'';
     return <li key={p.id} data-peripheral-id={p.id}>
      <div><strong>{componentTitle(p,lang)}</strong> <span className="agent-pill">{peripheralLabel(p.peripheral_kind,lang)}</span>
       <div className="agent-sub">{[p.facts?.manufacturer,p.facts?.serial_number?`S/N ${p.facts.serial_number}`:''].filter(Boolean).join(' · ')}</div>
       {linkedCard&&<div className="muted">{t.linkedCard}: {linkedCard}</div>}
       {possibleCard&&<div className="muted">{t.possibleCard}: {possibleCard}</div>}
      </div><Pill state={linkedCard?'matched':'pending'} label={linkedCard?t.linkedCard:t.observed}/>
     </li>;
    })}
   </ul>}
  </section>}
  {isSystem&&<div className="agent-detail-grid">
   <section className="panel padded"><h2>{t.discrepancies}</h2>
    {(detail.context_discrepancies||[]).length===0?<p className="muted">{t.noDiscrepancies}</p>:<div className="agent-list">
     {(detail.context_discrepancies||[]).map(d=><div className="agent-list-item" key={d.id} data-discrepancy-id={d.id}>
      <div><strong>{discrepancyKindLabel(d.kind,lang)}</strong> {d.component?`· ${componentLabel(d.component,lang)}`:d.hostname?`· ${d.hostname}`:''}
       {discrepancyNote(d,lang)&&<div className="agent-sub" data-discrepancy-note={d.id}>{discrepancyNote(d,lang)}</div>}
       <div className="agent-sub"><Pill state={d.status} label={discrepancyStatusLabel(d.status,lang)}/> {fmtDate(d.created_at,lang)}</div></div>
      {writer&&<div className="agent-row-actions">
       {d.status==='open'&&<><button type="button" disabled={busy} onClick={()=>void resolveDisc(d,'acknowledge')}>{t.resolveAck}</button><button type="button" disabled={busy} onClick={()=>void resolveDisc(d,'ignore')}>{t.resolveIgnore}</button></>}
       {d.status!=='open'&&<button type="button" disabled={busy} onClick={()=>void resolveDisc(d,'open')}>{t.resolveOpen}</button>}
      </div>}
     </div>)}
    </div>}
   </section>
   <section className="panel padded"><h2>{t.reconciliation}</h2>
    {(detail.inventory_suggestions||[]).length===0?<p className="muted">{t.noReconciliation}</p>:<div className="agent-list">
     {(detail.inventory_suggestions||[]).map(g=><div className="agent-list-item" key={g.id} data-inventory-suggestion-id={g.id}>
      <div><strong>{operationLabel(g.operation,lang)}</strong>{g.asset_name?` · ${g.asset_name}`:''}{g.source_host_name?` · ${g.source_host_name} →`:''}{g.target_host_name?` ${g.target_host_name}`:''}
       <div className="agent-sub"><Pill state={g.status} label={suggestionStatusLabel(g.status,lang)}/></div></div>
      {writer&&g.status==='suggested'&&<div className="agent-row-actions"><button type="button" disabled={busy} onClick={()=>void resolveSugg(g,'confirm')}>{t.confirmSugg}</button><button type="button" disabled={busy} onClick={()=>void resolveSugg(g,'reject')}>{t.rejectSugg}</button></div>}
     </div>)}
    </div>}
   </section>
  </div>}
  {isSystem&&<section className="panel padded"><h2>{t.stockSuggestions}</h2>
   {stockSuggestions.length===0?<p className="muted">{t.noStockSuggestions}</p>:<div className="agent-list">
    {stockSuggestions.map(g=><div className="agent-list-item" key={g.id} data-stock-suggestion-id={g.id}>
     <div><strong className="agent-mono">{g.serial_normalized}</strong> <span className="muted">· {t.stockCandidate}: {g.candidate_stock_item_name||'—'} · {t.quantity}: {g.candidate_quantity??'—'}</span>
      <div className="agent-sub"><Pill state={g.status} label={suggestionStatusLabel(g.status,lang)}/>{g.hostname?` · ${g.hostname}`:''}</div></div>
     {writer&&g.status==='suggested'&&<div className="agent-row-actions"><button type="button" disabled={busy||!g.candidate_stock_item_id} onClick={()=>void resolveStock(g,'confirm')}>{t.confirmSugg}</button><button type="button" disabled={busy} onClick={()=>void resolveStock(g,'reject')}>{t.rejectSugg}</button></div>}
    </div>)}
   </div>}
  </section>}
  <section className="panel padded agent-detail-technical">
   <details><summary>{t.technical}</summary>
    <h3>{t.identifiers}</h3><div className="agent-identifier-list">{(detail.identifiers||[]).length?(detail.identifiers||[]).map((i,idx)=><div className="agent-list-item" key={i.kind+i.value+idx}>
      <span><span className="agent-pill" data-state={i.strength==='strong'?'matched':'pending'}>{i.strength==='strong'?t.strongID:t.weakID}</span> <code className="agent-mono">{i.kind} = {i.value}</code></span></div>):<p className="muted">—</p>}</div>
    <h3>{t.matches}</h3>{(detail.matches||[]).length?<div className="agent-list">{(detail.matches||[]).map(m=><div className="agent-list-item" key={m.id}><span>{m.asset_name||m.asset_id||'—'}</span><span className="muted">{m.match_type}</span></div>)}</div>:<p className="muted">{t.noMatches}</p>}
    <h3>{t.candidates}</h3>{(detail.card_candidates||detail.candidates||[]).length?<div className="agent-list">{((detail.card_candidates||detail.candidates||[]).map(c=><div className="agent-list-item" key={c.asset_id}><span>{c.name}{c.inventory_number?` · ${c.inventory_number}`:''}{c.serial_number?` · ${c.serial_number}`:''}</span><span className="muted">{c.reason||c.accounting||''}</span></div>))}</div>:<p className="muted">{t.noCandidates}</p>}
    <h3>{t.facts}</h3><pre className="agent-json">{JSON.stringify(detail.facts||{},null,2)}</pre>
   </details>
  </section>
 </div>;
}
