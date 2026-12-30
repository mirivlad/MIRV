import {useEffect,useRef,useState} from 'react';
import type {FormEvent} from 'react';
import type {Lang} from './i18n';
import {DirectoryPicker,errCode,errText,newKey} from './agentCommon';
import type {Api,Org} from './agentCommon';
import {accountingLabel,componentLabel,lifecycleStateLabel,peripheralLabel} from './agentDiscoveredCommon';
import type {Candidate,Detail,LinkedAsset} from './agentDiscoveredCommon';

type PreviewComp={observation_id:string;component:string;name:string;component_type:string;manufacturer:string;serial_number:string;inventory_number:string;
 facts:Record<string,unknown>;preview:{state:string;reason?:string;asset_id?:string;candidate_asset_ids?:string[];candidates?:Candidate[]}};
type PreviewPeriph={observation_id:string;peripheral_kind:string;name:string;manufacturer:string;serial_number:string;model:string;
 facts:Record<string,unknown>;candidates:Candidate[];action:'create'|'reuse'|'ambiguous'};
export type AdoptionPreview={observation_id:string;org_id:string;version:number;
 suggested:{name:string;kind:'pc'|'server';manufacturer?:string;serial_number?:string;inventory_number?:string;accounting?:string};
 strong_state:string;has_strong_id:boolean;can_create:boolean;warnings:string[];linked_asset?:LinkedAsset|null;
 candidates:Candidate[];components:PreviewComp[];peripherals:PreviewPeriph[]};

const labels={
 ru:{title:'Принятие ПК на учёт',subtitle:'Одно подтверждение создаёт учётную карточку и внутренние комплектующие как первичную инвентаризацию без складских движений.',
  linkTitle:'Привязка к существующей карточке',linkSubtitle:'Выберите существующий актив организации. Его поля не изменяются; отсутствующие комплектующие будут добавлены по правилам первичной инвентаризации.',
  loading:'Загрузка предпросмотра…',retry:'Повторить',previewError:'Не удалось загрузить предпросмотр',
  fields:'Данные актива',organization:'Организация',name:'Название',kind:'Тип актива',inventoryNumber:'Инвентарный номер (необязательно)',accounting:'Состояние учёта',
  notes:'Примечание',employee:'Сотрудник',department:'Подразделение',location:'Помещение',responsible:'Материально ответственный',
  employeeHint:'Сотрудник — запись справочника «Сотрудники»; это не актив. Можно оставить пустым.',none:'— Не выбрано —',
  preview:'Предпросмотр результата',hostNew:'Будет создан актив',hostLink:'Будет привязано к существующей карточке',noInventory:'без инвентарного номера',
  components:'Внутренние комплектующие',noComponents:'Внутренние комплектующие не обнаружены.',
  peripherals:'Подключённая периферия',peripheralsHint:'Мониторы и принтеры учитываются как отдельные активы со связью с ПК. Клавиатуры, мыши и прочую периферию можно оставить наблюдаемой или выбрать для учёта.',
  includePeripheral:'Учесть как отдельный актив',observedOnly:'Оставить наблюдаемой',existingCard:'Будет связана существующая карточка',
  chooseExisting:'Выберите существующую карточку',possibleCards:'Возможные карточки',createNew:'Будет создан отдельный актив',createNewChoice:'Создать новую карточку',peripheralInventory:'Инвентарный номер периферии (необязательно)',
  noPeripherals:'Подключённая периферия не обнаружена.',componentWillCreate:'Будет создана новая карточка комплектующей',
  componentWillReuse:'Будет связана существующая карточка',componentConflict:'Конфликт: существующая карточка в другом месте; после принятия будет предложено перемещение или установка',
  componentAmbiguous:'Неоднозначно: требуется ручное решение по комплектующей',componentSkipped:'Пропущено',
  warningWeak:'У системы нет сильных идентификаторов (серийного номера или UUID). Принятие выполняется вручную с предупреждением; связь сохранится с агентом и наблюдением, автоматическое объединение не выполняется.',
  warningStrongMatch:'Найдена существующая карточка по сильному идентификатору. Создание дубля недоступно — используйте привязку к существующей карточке.',
  warningStrongConflict:'Сильные идентификаторы конфликтуют или неоднозначны. Исправьте конфликт в Inventory; обходить его нельзя.',
  warningAlreadyLinked:'Устройство уже связано с карточкой. Откройте карточку актива.',warningInvalidTarget:'Выбранная карточка недоступна для привязки.',
  submitCreate:'Принять на учёт',submitLink:'Привязать к карточке',submitting:'Сохранение…',cancel:'Отмена',
  searchAssets:'Поиск существующего актива',searchPlaceholder:'Название, инвентарный или серийный номер',find:'Найти',searching:'Поиск…',
  selectAsset:'Выберите карточку актива',noAssets:'Карточки не найдены',assetOption:'название',serial:'серийный',inventory:'инв. №',
  invalidForm:'Укажите название актива и корректные данные.',ambiguousPeripheral:'Для неоднозначной периферии выберите существующую карточку, создайте новую или оставьте её наблюдаемой.',
  loadingAssets:'Загрузка карточек…',previewHostName:'Название',previewHostKind:'Тип',previewSerial:'Серийный номер',previewAccounting:'Учёт',
  previewCount:'Комплектующих: создаётся {c}, используется существующих {r}, конфликтов/неоднозначностей {w}',previewPeripherals:'Периферии: учитывается {i}, наблюдается {o}',
  noStrongSerial:'Серийный номер не определён',yes:'Да',no:'Нет'},
 en:{title:'Accept PC into accounting',subtitle:'One confirmation creates the accounting card and internal components as primary inventory without stock movements.',
  linkTitle:'Link to an existing card',linkSubtitle:'Choose an existing organization asset. Its fields are not changed; missing components are added using primary inventory rules.',
  loading:'Loading preview…',retry:'Retry',previewError:'Could not load preview',
  fields:'Asset fields',organization:'Organization',name:'Name',kind:'Asset type',inventoryNumber:'Inventory number (optional)',accounting:'Accounting state',
  notes:'Note',employee:'Employee',department:'Department',location:'Location',responsible:'Custodian',
  employeeHint:'Employee is a directory “Staff” record, not an asset. It may be left empty.',none:'— Not selected —',
  preview:'Result preview',hostNew:'Asset to create',hostLink:'Will be linked to an existing card',noInventory:'without inventory number',
  components:'Internal components',noComponents:'No internal components discovered.',
  peripherals:'Connected peripherals',peripheralsHint:'Monitors and printers are accounted as separate assets linked to the PC. Keyboards, mice and other peripherals can remain observed or be selected for accounting.',
  includePeripheral:'Account as a separate asset',observedOnly:'Leave observed',existingCard:'Existing card will be linked',
  chooseExisting:'Choose an existing card',possibleCards:'Possible cards',createNew:'A separate asset will be created',createNewChoice:'Create a new card',peripheralInventory:'Peripheral inventory number (optional)',
  noPeripherals:'No connected peripherals discovered.',componentWillCreate:'A new component card will be created',
  componentWillReuse:'An existing card will be linked',componentConflict:'Conflict: an existing card is elsewhere; a move or install proposal will appear after acceptance',
  componentAmbiguous:'Ambiguous: a manual component decision is required',componentSkipped:'Skipped',
  warningWeak:'This system has no strong identifiers (serial number or UUID). Acceptance is explicit with a warning; the link stays bound to the agent and observation and no unsafe auto-merge is performed.',
  warningStrongMatch:'An existing card matches a strong identifier. Creating a duplicate is unavailable — use linking to an existing card.',
  warningStrongConflict:'Strong identifiers conflict or are ambiguous. Resolve the Inventory conflict first; it cannot be bypassed.',
  warningAlreadyLinked:'This device is already linked to a card. Open the asset card.',warningInvalidTarget:'The selected card is unavailable for linking.',
  submitCreate:'Accept into accounting',submitLink:'Link to card',submitting:'Saving…',cancel:'Cancel',
  searchAssets:'Search existing assets',searchPlaceholder:'Name, inventory or serial number',find:'Find',searching:'Searching…',
  selectAsset:'Choose an asset card',noAssets:'No cards found',assetOption:'name',serial:'serial',inventory:'inv. no.',
  invalidForm:'Enter an asset name and valid values.',ambiguousPeripheral:'For an ambiguous peripheral choose an existing card, create a new card or leave it observed.',
  loadingAssets:'Loading cards…',previewHostName:'Name',previewHostKind:'Type',previewSerial:'Serial number',previewAccounting:'Accounting',
  previewCount:'Components: {c} created, {r} reused, {w} conflicts/ambiguous',previewPeripherals:'Peripherals: {i} accounted, {o} observed',
  noStrongSerial:'Serial number not determined',yes:'Yes',no:'No'}
};

function candidateLabel(c:Candidate):string{
 return `${c.name}${c.inventory_number?' · '+c.inventory_number:''}${c.serial_number?' · '+c.serial_number:''}`;
}

export function AgentAdoptionForm({api,orgs,lang,detail,mode,onAdopted,onSessionLost,onCancel}:{
 api:Api;orgs:Org[];lang:Lang;detail:Detail;mode:'create'|'link';onAdopted:(assetId:string,orgId:string)=>void;onSessionLost:()=>void;onCancel?:()=>void;
}){
 const t=labels[lang],ru=lang==='ru';
 const [preview,setPreview]=useState<AdoptionPreview|null>(null),[loading,setLoading]=useState(true),[previewError,setPreviewError]=useState<unknown>(null),[refresh,setRefresh]=useState(0);
 const [fields,setFields]=useState({name:detail.hostname||'',kind:'pc' as 'pc'|'server',inventory_number:'',accounting:'unrecorded',department_id:'',location_id:'',user_id:'',responsible_id:'',notes:''});
 const initialized=useRef(false);
 const [choices,setChoices]=useState<Record<string,{include:boolean;inventory_number:string;asset_id:string}>>({});
 const [linkAssetId,setLinkAssetId]=useState(''),[linkQuery,setLinkQuery]=useState(''),[linkApplied,setLinkApplied]=useState(''),[linkRows,setLinkRows]=useState<Candidate[]>([]),[linkBusy,setLinkBusy]=useState(false),[linkError,setLinkError]=useState<unknown>(null);
 const [busy,setBusy]=useState(false),[failure,setFailure]=useState('');
 const attempt=useRef<{fingerprint:string;key:string}|null>(null);
 const formRef=useRef<HTMLElement>(null);
 useEffect(()=>{formRef.current?.scrollIntoView({block:'nearest'})},[]);
 useEffect(()=>{
  let alive=true;setLoading(true);setPreviewError(null);setPreview(null);
  const suffix=mode==='link'&&linkAssetId?'?asset_id='+encodeURIComponent(linkAssetId):'';
  api<AdoptionPreview>('/agents/discovered/'+detail.id+'/adoption-preview'+suffix).then(p=>{
   if(!alive)return;setPreview(p);setLoading(false);
   if(!initialized.current){
    initialized.current=true;
    setFields(f=>({...f,name:p.suggested?.name||detail.hostname||'',kind:p.suggested?.kind==='server'?'server':'pc',
     inventory_number:p.suggested?.inventory_number||'',accounting:p.suggested?.accounting||'unrecorded'}));
   }
   setChoices(prev=>{
    const next={...prev};
    for(const item of p.peripherals||[]){
     if(!next[item.observation_id]){
      const preferred=item.action==='reuse'&&item.candidates?.length===1?item.candidates[0].asset_id:'';
      const includeDefault=(item.peripheral_kind==='monitor'||item.peripheral_kind==='printer')&&item.action!=='ambiguous';
      next[item.observation_id]={include:includeDefault,inventory_number:'',asset_id:preferred};
     }
    }
    return next;
   });
  }).catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setLoading(false);setPreviewError(e)});
  return()=>{alive=false};
 },[api,detail.id,mode,linkAssetId,refresh,onSessionLost]);
 useEffect(()=>{
  if(mode!=='link')return;
  let alive=true;setLinkBusy(true);setLinkError(null);
  api<Candidate[]>('/inventory/assets?org='+encodeURIComponent(detail.org_id)+'&q='+encodeURIComponent(linkApplied)+'&offset=0')
   .then(list=>{if(alive){setLinkRows(list.filter(a=>!a.archived_at&&['pc','server'].includes(String(a.kind||'')))
    .map(a=>({...a,asset_id:a.id||a.asset_id})));setLinkBusy(false)}})
   .catch(e=>{if(!alive)return;if(errCode(e)==='unauthenticated'){onSessionLost();return}setLinkError(e);setLinkBusy(false)});
  return()=>{alive=false};
 },[api,detail.org_id,mode,linkApplied,onSessionLost]);
 const allLinkOptions=(()=>{
  const map=new Map<string,Candidate>();
  for(const c of (preview?.candidates||[])){if(c.asset_id)map.set(c.asset_id,c)}
  for(const a of linkRows){const key=a.asset_id;if(key)map.set(key,a)}
  return Array.from(map.values());
 })();
 const activePreview=preview;
 const warning=(w:string)=>w==='weak_identity'?t.warningWeak:w==='strong_match'?t.warningStrongMatch:w==='strong_conflict'?t.warningStrongConflict:w==='already_linked'?t.warningAlreadyLinked:w==='invalid_target'?t.warningInvalidTarget:'';
 function put<K extends keyof typeof fields>(key:K,value:typeof fields[K]){setFields(prev=>({...prev,[key]:value}))}
 function updateChoice(id:string,patch:Partial<{include:boolean;inventory_number:string;asset_id:string}>){
  setChoices(prev=>({...prev,[id]:{...(prev[id]||{include:false,inventory_number:'',asset_id:''}),...patch}}));
 }
 function componentStateLabel(c:PreviewComp):string{
  const st=c.preview?.state||'';return st==='create'?t.componentWillCreate:st==='reuse'?t.componentWillReuse:st==='conflict'?t.componentConflict:st==='ambiguous'?t.componentAmbiguous:lifecycleStateLabel(st,lang);
 }
 async function submit(e:FormEvent){
  e.preventDefault();if(busy||loading||!activePreview||!activePreview.can_create)return;
  if(mode==='create'&&!fields.name.trim()){setFailure(t.invalidForm);return}
  if(mode==='link'&&!linkAssetId){setFailure(t.invalidForm);return}
  const peripherals:Record<string,unknown>[]=[];
  for(const p of activePreview.peripherals||[]){
   const ch=choices[p.observation_id]||{include:false,inventory_number:'',asset_id:''};
   if(!ch.include)continue;
   const candidates=p.candidates||[];
   const strongAmbiguous=candidates.some(c=>c.reason==='strong');
   const createNew=ch.asset_id==='__new__'&&!strongAmbiguous;
   const chosenId=createNew?'':ch.asset_id;
   if(p.action==='ambiguous'&&!chosenId&&!createNew){setFailure(t.ambiguousPeripheral);return}
   const isNew=createNew||candidates.length===0;
   const row:Record<string,unknown>={observation_id:p.observation_id,include:true,
    inventory_number:isNew?(ch.inventory_number||null):null};
   if(chosenId)row.asset_id=chosenId;
   if(createNew)row.create_new=true;
   peripherals.push(row);
  }
  const body=mode==='link'
   ? {version:detail.version,asset_id:linkAssetId,fields:{},peripherals}
   : {version:detail.version,fields:{name:fields.name.trim(),kind:fields.kind,inventory_number:fields.inventory_number.trim(),accounting:fields.accounting,notes:fields.notes,
      department_id:fields.department_id||null,location_id:fields.location_id||null,user_id:fields.user_id||null,responsible_id:fields.responsible_id||null},peripherals};
  const fingerprint=JSON.stringify(body);
  if(attempt.current?.fingerprint!==fingerprint)attempt.current={fingerprint,key:newKey()};
  setBusy(true);setFailure('');
  try{
   const result=await api<{asset_id:string}>('/agents/discovered/'+detail.id+'/adopt',{...body,request_key:attempt.current.key});
   onAdopted(result.asset_id,detail.org_id);
  }catch(err){if(errCode(err)==='unauthenticated'){onSessionLost();return}setFailure(errText(err,lang))}
  finally{setBusy(false)}
 }
 const orgName=orgs.find(o=>o.id===detail.org_id)?.name||detail.org_id;
 const visiblePeripherals=activePreview?.peripherals||[];
 const includedPeriph=visiblePeripherals.filter(p=>choices[p.observation_id]?.include).length;
 const createCount=(activePreview?.components||[]).filter(c=>c.preview?.state==='create').length;
 const reuseCount=(activePreview?.components||[]).filter(c=>c.preview?.state==='reuse').length;
 const conflictCount=(activePreview?.components||[]).filter(c=>['conflict','ambiguous'].includes(c.preview?.state||'')).length;
 return <section className="panel padded agent-adopt" ref={formRef} aria-labelledby="agent-adopt-title">
  <div className="agent-section-head"><div><h2 id="agent-adopt-title">{mode==='link'?t.linkTitle:t.title}</h2><p className="muted">{mode==='link'?t.linkSubtitle:t.subtitle}</p></div>
   {onCancel&&<button type="button" id="agent-adopt-cancel" onClick={onCancel} disabled={busy}>{t.cancel}</button>}</div>
  {loading&&!activePreview?<p role="status" className="muted">{t.loading}</p>:previewError?<div className="agent-state" role="alert"><p className="error">{errText(previewError,lang)}</p><button type="button" onClick={()=>setRefresh(x=>x+1)}>{t.retry}</button></div>:activePreview&&<form onSubmit={e=>void submit(e)} className="agent-adopt-form">
   {mode==='create'&&<fieldset disabled={busy} className="agent-adopt-fieldset">
    <legend>{t.fields}</legend>
    <p className="muted">{t.organization}: <strong>{orgName}</strong></p>
    <div className="agent-form-grid">
     <label>{t.name}<input id="agent-adopt-name" required maxLength={255} value={fields.name} onChange={e=>put('name',e.target.value)} autoFocus/></label>
     <label>{t.kind}<select id="agent-adopt-kind" value={fields.kind} onChange={e=>put('kind',e.target.value as 'pc'|'server')}><option value="pc">{ru?'Компьютер':'Computer'}</option><option value="server">{ru?'Сервер':'Server'}</option></select></label>
     <label>{t.inventoryNumber}<input id="agent-adopt-inventory" maxLength={128} value={fields.inventory_number} onChange={e=>put('inventory_number',e.target.value)}/></label>
     <label>{t.accounting}<select id="agent-adopt-accounting" value={fields.accounting} onChange={e=>put('accounting',e.target.value)}><option value="unrecorded">{accountingLabel('unrecorded',lang)}</option><option value="booked">{accountingLabel('booked',lang)}</option><option value="written_off">{accountingLabel('written_off',lang)}</option></select></label>
    </div>
    <div className="agent-form-grid">
     <DirectoryPicker id="agent-adopt-user" api={api} org={detail.org_id} kind="staff" value={fields.user_id} label={t.employee} lang={lang} disabled={busy} onChange={v=>put('user_id',v)}/>
     <DirectoryPicker id="agent-adopt-department" api={api} org={detail.org_id} kind="department" value={fields.department_id} label={t.department} lang={lang} disabled={busy} onChange={v=>put('department_id',v)}/>
     <DirectoryPicker id="agent-adopt-location" api={api} org={detail.org_id} kind="location" value={fields.location_id} label={t.location} lang={lang} disabled={busy} onChange={v=>put('location_id',v)}/>
     <DirectoryPicker id="agent-adopt-responsible" api={api} org={detail.org_id} kind="staff" value={fields.responsible_id} label={t.responsible} lang={lang} disabled={busy} onChange={v=>put('responsible_id',v)}/>
    </div>
    <p className="muted agent-hint">{t.employeeHint}</p>
    <label>{t.notes}<textarea id="agent-adopt-notes" rows={2} maxLength={4000} value={fields.notes} onChange={e=>put('notes',e.target.value)}/></label>
   </fieldset>}
   {mode==='link'&&<div className="agent-link-picker">
    <label className="agent-field"><span>{t.selectAsset}</span>
     <select id="agent-adopt-asset" value={linkAssetId} disabled={busy} onChange={e=>setLinkAssetId(e.target.value)}>
      <option value="">{t.selectAsset}</option>
      {allLinkOptions.map(a=><option key={a.asset_id||a.id} value={a.asset_id||a.id}>{candidateLabel(a)}</option>)}
     </select></label>
    <div className="agent-inline-form">
     <label className="agent-field"><span>{t.searchAssets}</span><input id="agent-link-q" maxLength={255} placeholder={t.searchPlaceholder} value={linkQuery} onChange={e=>setLinkQuery(e.target.value)} onKeyDown={e=>{if(e.key==='Enter'){e.preventDefault();setLinkApplied(linkQuery.trim())}}} disabled={busy||linkBusy}/></label>
     <button type="button" id="agent-link-find" disabled={busy||linkBusy} onClick={()=>setLinkApplied(linkQuery.trim())}>{t.find}</button>
    </div>
    {linkBusy&&<span className="muted" role="status">{t.searching}</span>}
    {!!linkError&&<p className="error" role="alert">{errText(linkError,lang)}</p>}
   </div>}
   {(activePreview.warnings||[]).filter(w=>warning(w)).map(w=><p key={w} className="agent-warning" role={w==='weak_identity'?'status':'alert'}>{warning(w)}</p>)}
   <section className="agent-adopt-preview" aria-label={t.preview}><h3>{t.preview}</h3>
    {mode==='create'?<p id="agent-adopt-preview-host"><strong>{t.hostNew}:</strong> {fields.name||activePreview.suggested?.name} · {fields.kind==='server'?(ru?'Сервер':'Server'):(ru?'Компьютер':'Computer')} · {fields.inventory_number?`${t.inventoryNumber.split(' (')[0]}: ${fields.inventory_number}`:t.noInventory} · {accountingLabel(fields.accounting,lang)}</p>
     :<p id="agent-adopt-preview-host"><strong>{t.hostLink}:</strong> {allLinkOptions.find(a=>(a.asset_id||a.id)===linkAssetId)?.name||'—'}</p>}
    <p className="muted" id="agent-adopt-preview-counts">{t.previewCount.replace('{c}',String(createCount)).replace('{r}',String(reuseCount)).replace('{w}',String(conflictCount))} · {t.previewPeripherals.replace('{i}',String(includedPeriph)).replace('{o}',String(visiblePeripherals.length-includedPeriph))}</p>
    <h4>{t.components}</h4>
    {(activePreview.components||[]).length===0?<p className="muted">{t.noComponents}</p>:<ul className="agent-preview-list">
     {(activePreview.components||[]).map(c=><li key={c.observation_id} data-component-preview={c.observation_id} data-state={c.preview?.state||''}>
      <div><strong>{c.name||componentLabel(c.component,lang)}</strong> <span className="muted">{componentLabel(c.component,lang)}</span>
       {c.serial_number&&<div className="agent-sub">S/N {c.serial_number}</div>}
       {c.manufacturer&&<div className="agent-sub">{c.manufacturer}</div>}</div>
      <span className="agent-pill" data-state={c.preview?.state||''}>{componentStateLabel(c)}</span>
     </li>)}
    </ul>}
    <h4>{t.peripherals}</h4>
    <p className="muted">{t.peripheralsHint}</p>
    {visiblePeripherals.length===0?<p className="muted">{t.noPeripherals}</p>:<ul className="agent-preview-list agent-peripherals-list">
     {visiblePeripherals.map(p=>{
      const ch=choices[p.observation_id]||{include:false,inventory_number:'',asset_id:''};
      const candidates=p.candidates||[];
      const strongCandidates=candidates.some(c=>c.reason==='strong');
      const ambiguous=candidates.length>0&&p.action==='ambiguous';
      const forceChoice=ambiguous||(p.action==='reuse'&&candidates.length>1);
      const allowNew=ambiguous&&!strongCandidates;
      const showInventory=ch.include&&(candidates.length===0||(ch.asset_id==='__new__'&&allowNew));
      return <li key={p.observation_id} data-peripheral-preview={p.observation_id} data-kind={p.peripheral_kind} data-action={p.action}>
       <div className="agent-peripheral-info">
        <strong>{p.name}</strong> <span className="agent-pill">{peripheralLabel(p.peripheral_kind,lang)}</span>
        <div className="agent-sub">{p.manufacturer||''}{p.serial_number?` · S/N ${p.serial_number}`:''}</div>
        {p.action==='reuse'&&candidates.length===1&&<div className="muted">{t.existingCard}: {candidateLabel(candidates[0])}</div>}
        {ambiguous&&<div className="muted">{t.possibleCards}: {candidates.map(candidateLabel).join('; ')}</div>}
        {p.action==='reuse'&&candidates.length>1&&<div className="muted">{t.chooseExisting}: {candidates.map(candidateLabel).join('; ')}</div>}
       </div>
       <div className="agent-peripheral-controls">
        <label className="agent-check"><input type="checkbox" data-peripheral-include={p.observation_id} checked={ch.include} disabled={busy} onChange={e=>updateChoice(p.observation_id,{include:e.target.checked})}/><span>{ch.include?t.includePeripheral:t.observedOnly}</span></label>
        {ch.include&&forceChoice&&<label className="agent-field"><span>{t.chooseExisting}</span><select data-peripheral-asset={p.observation_id} value={ch.asset_id} disabled={busy} onChange={e=>updateChoice(p.observation_id,{asset_id:e.target.value})}><option value="">{t.chooseExisting}</option>{candidates.map(c=><option key={c.asset_id} value={c.asset_id}>{candidateLabel(c)}</option>)}{allowNew&&<option value="__new__">{t.createNewChoice}</option>}</select></label>}
        {showInventory&&<label className="agent-field"><span>{t.peripheralInventory}</span><input data-peripheral-inventory={p.observation_id} maxLength={128} value={ch.inventory_number} disabled={busy} onChange={e=>updateChoice(p.observation_id,{inventory_number:e.target.value})}/></label>}
        {showInventory&&<span className="muted">{t.createNew}</span>}
       </div>
      </li>;
     })}
    </ul>}
   </section>
   {!!failure&&<p className="error" role="alert" id="agent-adopt-error">{failure}</p>}
   <div className="agent-row-actions agent-adopt-actions">
    {onCancel&&<button type="button" onClick={onCancel} disabled={busy}>{t.cancel}</button>}
    <button type="submit" id="agent-adopt-submit" className="primary" disabled={busy||loading||!activePreview.can_create||(mode==='link'&&!linkAssetId)}>{busy?t.submitting:mode==='link'?t.submitLink:t.submitCreate}</button>
   </div>
  </form>}
 </section>;
}
