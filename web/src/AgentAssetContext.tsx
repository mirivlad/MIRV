import {useEffect,useState} from 'react';
import type {Lang} from './i18n';
import {errCode,errText,fmtDate,Pill} from './agentCommon';
import type {Api} from './agentCommon';
import {discrepancyKindLabel,discrepancyStatusLabel,operationLabel,suggestionStatusLabel} from './agentDiscoveredCommon';

type Ctx={
 linked:boolean;
 observation?:{id:string;agent_id?:string;match_state:string;last_seen_at?:string;hostname?:string;snapshot_sample_id?:string;snapshot_collected_at?:string;snapshot_received_at?:string;source?:string}|null;
 agent?:{id:string;hostname:string;os:string;arch:string;agent_version?:string;last_seen_at?:string;revoked_at?:string;archived_at?:string}|null;
 latest_snapshot?:{sample_id:string;snapshot_id:string;source:string;collected_at:string;received_at:string}|null;
 snapshots?:{sample_id:string;snapshot_id:string;source:string;collected_at:string;received_at:string}[];
 discrepancies?:{id:string;kind:string;severity:string;status:string;created_at:string;component?:string;details:Record<string,unknown>}[];
 inventory_suggestions?:{id:string;operation:string;status:string;asset_name?:string;target_host_name?:string}[] ;
 connected_peripherals?:{id:string;name:string;inventory_number?:string;serial_number?:string;accounting?:string;version:number;updated_at?:string}[];
};

const labels={
 ru:{status:'Состояние',title:'Обнаружение агентом',loading:'Загрузка данных агента…',retry:'Повторить',notLinked:'Карточка пока не связана с обнаруженной системой.',agent:'Агент',lastSeen:'Последняя связь',openAgent:'Карточка агента',
  openDiscovered:'К обнаруженной системе',lastSnapshot:'Последний снимок',snapshotHistory:'История снимков',noSnapshots:'Снимков нет',discrepancies:'Расхождения',noDiscrepancies:'Расхождений нет',
  suggestions:'Предложения сверки',noSuggestions:'Предложений сверки нет',peripherals:'Подключённые самостоятельные активы',noPeripherals:'Подключённых самостоятельных активов нет',open:'Открыть',inventory:'Инв. №',
  snapshot:'Снимок',received:'Получен',collected:'Собран',source:'Источник',error:'Не удалось загрузить данные агента'},
 en:{status:'State',title:'Agent discovery',loading:'Loading agent data…',retry:'Retry',notLinked:'This card is not linked to a discovered system yet.',agent:'Agent',lastSeen:'Last seen',openAgent:'Agent card',
  openDiscovered:'Open discovered system',lastSnapshot:'Latest snapshot',snapshotHistory:'Snapshot history',noSnapshots:'No snapshots',discrepancies:'Discrepancies',noDiscrepancies:'No discrepancies',
  suggestions:'Reconciliation proposals',noSuggestions:'No reconciliation proposals',peripherals:'Connected standalone assets',noPeripherals:'No connected standalone assets',open:'Open',inventory:'Inv. no.',
  snapshot:'Snapshot',received:'Received',collected:'Collected',source:'Source',error:'Could not load agent data'}
};

export function AgentAssetContext({api,assetId,orgId,lang,onOpenDiscovered,onOpenAgent,onOpenAsset,onSessionLost}:{
 api:Api;assetId:string;orgId:string|null;lang:Lang;onOpenDiscovered?:(id:string)=>void;onOpenAgent?:(id:string)=>void;onOpenAsset:(id:string)=>void;onSessionLost:()=>void;
}){
 const t=labels[lang];
 const [data,setData]=useState<Ctx|null>(null),[loading,setLoading]=useState(true),[error,setError]=useState<unknown>(null),[refresh,setRefresh]=useState(0);
 useEffect(()=>{
  if(!orgId){setLoading(false);return}
  let alive=true;setLoading(true);setError(null);
  api<Ctx>('/inventory/assets/'+assetId+'/agent').then(v=>{if(alive){setData(v);setLoading(false)}})
   .catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setError(e);setLoading(false)});
  return()=>{alive=false};
 },[api,assetId,orgId,refresh,onSessionLost]);
 if(!orgId)return null;
 if(loading&&!data)return <section className="panel inv-agent-context"><p className="inv-message" role="status">{t.loading}</p></section>;
 if(error)return <section className="panel inv-agent-context"><p className="inv-message error" role="alert">{errText(error,lang)} <button type="button" onClick={()=>setRefresh(x=>x+1)}>{t.retry}</button></p></section>;
 if(!data)return null;
 return <section className="panel inv-agent-context" aria-labelledby="inv-agent-context-heading">
  <div className="inv-agent-head"><h2 id="inv-agent-context-heading">{t.title}</h2>
   <div className="row-actions">
    {data.observation&&onOpenDiscovered&&<button type="button" id="inv-open-discovered" onClick={()=>onOpenDiscovered(data.observation!.id)}>{t.openDiscovered}</button>}
    {data.agent&&onOpenAgent&&<button type="button" id="inv-open-agent" onClick={()=>onOpenAgent(data.agent!.id)}>{t.openAgent}</button>}
   </div></div>
  {!data.linked&&<p className="muted">{t.notLinked}</p>}
  {data.linked&&<div className="inv-agent-grid">
   <div>
    <h3>{t.agent}</h3>
    {data.agent?<dl className="inv-agent-facts">
     <dt>{t.status}</dt><dd>{data.agent.hostname} · {data.agent.os} {data.agent.arch}</dd>
     <dt>{t.lastSeen}</dt><dd>{fmtDate(data.agent.last_seen_at,lang)}</dd>
     {data.observation?.snapshot_sample_id&&<><dt>{t.lastSnapshot}</dt><dd><code>{data.observation.snapshot_sample_id}</code> · {fmtDate(data.observation.snapshot_received_at||data.observation.snapshot_collected_at,lang)}</dd></>}
    </dl>:<p className="muted">—</p>}
    <h3>{t.snapshotHistory}</h3>
    {(data.snapshots||[]).length?<ul className="inv-agent-list">{data.snapshots!.slice(0,10).map(s=><li key={s.snapshot_id}><code>{s.sample_id}</code><span className="muted">{fmtDate(s.received_at,lang)}</span></li>)}</ul>:<p className="muted">{t.noSnapshots}</p>}
   </div>
   <div>
    <h3>{t.peripherals}</h3>
    {(data.connected_peripherals||[]).length?<ul className="inv-agent-list">{data.connected_peripherals!.map(p=><li key={p.id}>
     <div><button type="button" className="inv-asset-link" onClick={()=>onOpenAsset(p.id)}>{p.name}</button><div className="muted">{p.inventory_number?`${t.inventory}: ${p.inventory_number}`:''}{p.serial_number?` · S/N ${p.serial_number}`:''}</div></div>
     <button type="button" onClick={()=>onOpenAsset(p.id)}>{t.open}</button></li>)}</ul>:<p className="muted">{t.noPeripherals}</p>}
    <h3>{t.discrepancies}</h3>
    {(data.discrepancies||[]).length?<ul className="inv-agent-list">{data.discrepancies!.slice(0,15).map(d=><li key={d.id}>
     <div><strong>{discrepancyKindLabel(d.kind,lang)}</strong>{d.component?` · ${d.component}`:''}</div>
     <Pill state={d.status} label={discrepancyStatusLabel(d.status,lang)}/></li>)}</ul>:<p className="muted">{t.noDiscrepancies}</p>}
    <h3>{t.suggestions}</h3>
    {(data.inventory_suggestions||[]).length?<ul className="inv-agent-list">{data.inventory_suggestions!.slice(0,15).map(g=><li key={g.id}>
     <div><strong>{operationLabel(g.operation,lang)}</strong>{g.asset_name?` · ${g.asset_name}`:''}{g.target_host_name?` → ${g.target_host_name}`:''}</div>
     <Pill state={g.status} label={suggestionStatusLabel(g.status,lang)}/></li>)}</ul>:<p className="muted">{t.noSuggestions}</p>}
   </div>
  </div>}
 </section>;
}
