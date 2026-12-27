import {useEffect,useRef,useState} from 'react';
import type {ChangeEvent,FormEvent} from 'react';
import type {Lang} from './i18n';
import {errCode,errText,isWriter,newKey} from './agentCommon';
import type {Api,Org} from './agentCommon';
import './agent.css';

type Preview={sample_id:string;content_sha256:string;duplicate:boolean;conflict:boolean;status?:string;replayed?:boolean;
 warnings_count?:number;errors_count?:number;observations?:number;candidates?:unknown[];warnings?:unknown[];errors?:unknown[]};
const impText={
 ru:{title:'Импорт offline JSON',hint:'Тот же формат снимка v1, что у установленного агента (source=offline). Импорт требует права записи в организации и не создаёт агента или актив автоматически; обнаруженное сопоставляется в разделе «Обнаруженные устройства».',
 org:'Организация для импорта',chooseOrg:'Выберите организацию с правом записи',noWrite:'Нет доступных организаций с правом записи. Обратитесь к владельцу или администратору организации.',
 json:'JSON снимка',loadSample:'Загрузить пример',chooseFile:'Выбрать файл JSON',fileLoaded:'Файл загружен',fileError:'Не удалось прочитать файл',sampleLoaded:'Пример загружен',
 preview:'Предпросмотр',previewing:'Проверка…',previewResult:'Результат предпросмотра',valid:'Валиден',invalid:'Есть ошибки',duplicate:'Дубликат (идемпотентно)',conflict:'Конфликт содержимого',
 sampleId:'sample_id',contentHash:'Хеш содержимого',warnings:'Предупреждения',errors:'Ошибки',observations:'Наблюдения',host:'Хост',
 commit:'Импортировать',committing:'Импорт…',imported:'Импорт сохранён как обнаруженное устройство',importDuplicate:'Повторный импорт идемпотентен: новые записи не добавлены',importConflict:'sample_id уже импортирован с другим содержимым',
 invalidJson:'JSON не разобран',chooseOrgFirst:'Выберите организацию с правом записи',previewFirst:'Сначала выполните предпросмотр',conflictHint:'Импорт с этим sample_id и другим содержимым отклонён',duplicateHint:'Этот снимок уже импортирован; повторная отправка идемпотентна',
 reset:'Сбросить',loading:'Загрузка…',error:'Не удалось выполнить операцию',close:'Закрыть'},
 en:{title:'Offline JSON import',hint:'The same snapshot v1 format as the installed agent (source=offline). Import requires write access in the organization and never creates an agent or asset automatically; discovered devices are matched in Discovered devices.',
 org:'Import organization',chooseOrg:'Select an organization with write access',noWrite:'No organizations with write access are available. Ask the organization owner or administrator.',
 json:'Snapshot JSON',loadSample:'Load sample',chooseFile:'Choose JSON file',fileLoaded:'File loaded',fileError:'Could not read the file',sampleLoaded:'Sample loaded',
 preview:'Preview',previewing:'Checking…',previewResult:'Preview result',valid:'Valid',invalid:'Has errors',duplicate:'Duplicate (idempotent)',conflict:'Content conflict',
 sampleId:'sample_id',contentHash:'Content hash',warnings:'Warnings',errors:'Errors',observations:'Observations',host:'Host',
 commit:'Import',committing:'Importing…',imported:'Import saved as a discovered device',importDuplicate:'Repeated import is idempotent: no new records were added',importConflict:'sample_id was already imported with different content',
 invalidJson:'JSON could not be parsed',chooseOrgFirst:'Select an organization with write access',previewFirst:'Run preview first',conflictHint:'Import with this sample_id and different content is rejected',duplicateHint:'This snapshot is already imported; repeated submission is idempotent',
 reset:'Reset',loading:'Loading…',error:'Operation failed',close:'Close'}
};
function sampleSnapshot(){
 return JSON.stringify({schema_version:1,sample_id:crypto.randomUUID(),source:'offline',agent_id:null,
  collected_at:new Date().toISOString(),agent_version:'1.0.0',collector_version:'1.0.0',
  host:{hostname:'offline-demo',domain:null,fqdn:null,timezone:null},
  sections:{system:{hostname:'offline-demo',domain:null,arch:'amd64',boot_time:null,firmware_mode:'legacy',tpm:null,vendor:null,model:null,version:null},
   smbios:{manufacturer:null,product_name:null,uuid:null,serial_number:'OFFLINE-DEMO-'+Math.floor(Math.random()*1e6),sku:null,asset_tag:null,family:null},
   os:{name:'Windows 11 Pro',version:'10.0.26100',build:'26100',arch:'amd64',installation_id:null,machine_id:null,installed_at:null}},
  warnings:[],errors:[]},null,2);
}
export function AgentImport({api,orgs,lang,onSessionLost}:{api:Api;orgs:Org[];lang:Lang;onSessionLost:()=>void}){
 const t=impText[lang],ru=lang==='ru';
 const writeOrgs=orgs.filter(isWriter);
 const [org,setOrg]=useState(''),[text,setText]=useState(''),[fileName,setFileName]=useState('');
 const [preview,setPreview]=useState<Preview|null>(null),[hostName,setHostName]=useState(''),[previewLoading,setPreviewLoading]=useState(false),[commitBusy,setCommitBusy]=useState(false),[fileBusy,setFileBusy]=useState(false);
 const [error,setError]=useState(''),[notice,setNotice]=useState(''),[committed,setCommitted]=useState(false),[commitKey,setCommitKey]=useState('');
 const fileRef=useRef<HTMLInputElement>(null),sequence=useRef(0);
 const busy=previewLoading||commitBusy||fileBusy;
 useEffect(()=>{if(org&&!busy&&!writeOrgs.some(o=>o.id===org)){sequence.current++;setOrg('');setPreview(null);setHostName('');setCommitted(false)}},[orgs,org,busy,writeOrgs]);
 function resetPreviewUI(){setPreview(null);setHostName('');setError('');setNotice('');setCommitted(false)}
 function changeInput(value:string,name:string){if(busy)return;sequence.current++;resetPreviewUI();setText(value);setFileName(name)}
 function changeOrg(value:string){if(busy)return;sequence.current++;resetPreviewUI();setOrg(value)}
 async function readFile(e:ChangeEvent<HTMLInputElement>){
  const file=e.target.files?.[0];if(!file||busy)return;
  const ticket=++sequence.current;setError('');setNotice('');setFileBusy(true);
  try{
   const value=await file.text();
   if(ticket!==sequence.current)return;
   setText(value);setFileName(file.name);resetPreviewUI();setNotice(t.fileLoaded);
  }catch{
   if(ticket===sequence.current)setError(t.fileError);
  }finally{
   if(ticket===sequence.current)setFileBusy(false);
   if(fileRef.current)fileRef.current.value='';
  }
 }
 function parseText():Record<string,unknown>|null{
  if(!text.trim()){setError(t.invalidJson);return null}
  try{const v=JSON.parse(text);if(!v||typeof v!=='object'||Array.isArray(v)){setError(t.invalidJson);return null}return v as Record<string,unknown>}
  catch{setError(t.invalidJson);return null}
 }
 async function runPreview(e?:FormEvent){
  if(e)e.preventDefault();if(busy)return;setError('');setNotice('');setPreview(null);setCommitted(false);setHostName('');
  if(!org){setError(t.chooseOrgFirst);return}
  const parsed=parseText();if(!parsed)return;
  const host=parsed.host&&typeof parsed.host==='object'?(parsed.host as Record<string,unknown>).hostname:undefined;
  setHostName(typeof host==='string'?host:'');
  const ticket=++sequence.current,requestedOrg=org;
  setPreviewLoading(true);
  try{
   const p=await api<Preview>('/agents/import/preview',{org_id:requestedOrg,snapshot:parsed});
   if(ticket!==sequence.current)return;
   setPreview(p);setCommitKey(newKey());
  }catch(err){
   if(ticket!==sequence.current)return;
   if(errCode(err)==='unauthenticated'){onSessionLost();return}
   setError(errText(err,lang));
  }finally{if(ticket===sequence.current)setPreviewLoading(false)}
 }
 async function commit(){
  if(!preview||busy||!org)return;
  const parsed=parseText();if(!parsed)return;
  const ticket=sequence.current,requestedOrg=org,requestedPreview=preview;
  setCommitBusy(true);setError('');setNotice('');
  try{
   const r=await api<Preview>('/agents/import',{org_id:requestedOrg,snapshot:parsed,request_key:commitKey,content_sha256:requestedPreview.content_sha256});
   if(ticket!==sequence.current)return;
   setCommitted(true);setNotice(r.status==='duplicate'||r.replayed?t.importDuplicate:t.imported);
  }catch(err){
   if(ticket!==sequence.current)return;
   if(errCode(err)==='unauthenticated'){onSessionLost();return}
   setError(errText(err,lang));
  }finally{if(ticket===sequence.current)setCommitBusy(false)}
 }
 const canCommit=!!preview&&!preview.duplicate&&!preview.conflict&&!committed&&!!org&&!busy;
 return <div className="agents-page agent-import">
  <div className="agent-page-head"><h1>{t.title}</h1></div>
  <p className="agent-hint">{t.hint}</p>
  {!writeOrgs.length&&<p className="error" role="alert">{t.noWrite}</p>}
  <section className="panel padded">
   <div className="agent-form-grid">
    <label>{t.org}<select id="agent-import-org" required value={org} disabled={busy||!writeOrgs.length} onChange={e=>changeOrg(e.target.value)}>
     <option value="">{t.chooseOrg}</option>{writeOrgs.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}</select></label>
    <div className="agent-form-actions"><button type="button" id="agent-import-sample" disabled={busy} onClick={()=>{if(busy)return;changeInput(sampleSnapshot(),'');setNotice(t.sampleLoaded)}}>{t.loadSample}</button><label className={'agent-file-label'+(busy?' agent-disabled':'')} aria-disabled={busy}><span>{t.chooseFile}</span><input ref={fileRef} id="agent-import-file" type="file" accept=".json,application/json" disabled={busy} onChange={e=>void readFile(e)}/></label></div>
   </div>
   {fileName&&<p className="muted">{fileName}</p>}
   <label>{t.json}<textarea id="agent-import-json" rows={10} spellCheck={false} disabled={busy} value={text} onChange={e=>changeInput(e.target.value,'')}/></label>
   <div className="agent-row-actions"><button type="button" id="agent-import-preview" className="primary" disabled={busy||!writeOrgs.length} onClick={()=>void runPreview()}>{previewLoading?t.previewing:t.preview}</button><button type="button" id="agent-import-clear" disabled={busy} onClick={()=>{if(busy)return;changeInput('','');if(fileRef.current)fileRef.current.value=''}}>{t.reset}</button></div>
  </section>
  {error&&<p className="error" role="alert" id="agent-import-error">{error}</p>}
  {notice&&<p className="notice" role="status" id="agent-import-notice">{notice}</p>}
  {preview&&<section className="panel padded agent-import-result" id="agent-import-result">
   <h2>{t.previewResult}</h2>
   <p>{preview.conflict?<span className="agent-pill" data-state="conflict">{t.conflict}</span>:preview.duplicate?<span className="agent-pill" data-state="pending">{t.duplicate}</span>:<span className="agent-pill" data-state="online">{t.valid}</span>}</p>
   <dl className="agent-facts">
    {hostName&&<><dt>{t.host}</dt><dd>{hostName}</dd></>}
    <dt>{t.sampleId}</dt><dd><code className="agent-mono">{preview.sample_id}</code></dd>
    <dt>{t.contentHash}</dt><dd><code className="agent-mono">{preview.content_sha256}</code></dd>
    <dt>{t.warnings}</dt><dd>{preview.warnings_count??(Array.isArray(preview.warnings)?preview.warnings.length:0)}</dd>
    <dt>{t.errors}</dt><dd>{preview.errors_count??(Array.isArray(preview.errors)?preview.errors.length:0)}</dd>
    <dt>{t.observations}</dt><dd>{preview.observations??0}</dd>
   </dl>
   {preview.conflict&&<p className="error" role="alert">{t.conflictHint}</p>}
   {preview.duplicate&&!preview.conflict&&<p className="muted">{t.duplicateHint}</p>}
   <div className="agent-row-actions"><button type="button" id="agent-import-commit" className="primary" disabled={!canCommit||busy} onClick={()=>void commit()}>{commitBusy?t.committing:t.commit}</button></div>
  </section>}
 </div>;
}
