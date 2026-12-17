import {useEffect,useRef,useState} from 'react';
import type {API} from './Inventory';
import type {Lang} from './i18n';
type Org={id:string;name:string;role:string};
type Props={api:API;orgs:Org[];scope:string;lang:Lang;onClose:()=>void;onSaved:()=>void;onDirty:(dirty:boolean)=>void;onSessionLost:()=>void};
const write=(role:string)=>['owner','admin','editor'].includes(role);
export default function ExchangeDialog({api,orgs,scope,lang,onClose,onSaved,onDirty,onSessionLost}:Props){
 const ru=lang==='ru',tr=(a:string,b:string)=>ru?a:b;
 const [org,setOrg]=useState(orgs.some(o=>o.id===scope)?scope:orgs.length===1?orgs[0].id:'');
 const [file,setFile]=useState<File|null>(null),[busy,setBusy]=useState(false),[count,setCount]=useState<number|null>(null),[done,setDone]=useState<number|null>(null),[error,setError]=useState('');
 const dialog=useRef<HTMLDialogElement>(null),attempt=useRef<{org:string;format:string;data:string;key:string}|null>(null);
 const allowed=write(orgs.find(o=>o.id===org)?.role||'');
 useEffect(()=>{const el=dialog.current;el?.showModal();return()=>{onDirty(false);if(el?.open)el.close()}},[onDirty]);
 function reset(f:File|null){setFile(f);setCount(null);setDone(null);setError('');attempt.current=null;onDirty(!!f)}
 async function download(format:string){if(busy||!org)return;setBusy(true);setError('');try{const r=await fetch('/api/v1/inventory/export?org='+encodeURIComponent(org)+'&format='+format,{credentials:'same-origin',cache:'no-store'});if(r.status===401){onSessionLost();return}if(!r.ok)throw new Error('export');const url=URL.createObjectURL(await r.blob());const a=document.createElement('a');a.href=url;a.download='mirv-assets.'+format;document.body.appendChild(a);a.click();a.remove();window.setTimeout(()=>URL.revokeObjectURL(url),1000)}catch{setError(tr('Не удалось выгрузить список. Лимит: 1000 карточек.','Export failed. Limit: 1000 cards.'))}finally{setBusy(false)}}
 function close(){if(!busy){onDirty(false);onClose()}}
 async function run(preview:boolean){
  if(busy||!org||!allowed||!file)return;
  setBusy(true);setError('');
  try{
   if(preview){setCount(null);setDone(null)}
   if(!attempt.current){const format=file.name.toLowerCase().endsWith('.xlsx')?'xlsx':file.name.toLowerCase().endsWith('.csv')?'csv':'';
    if(!format||file.size>6*1024*1024)throw new Error('invalid_import_file');
    const data=await new Promise<string>((resolve,reject)=>{const reader=new FileReader();reader.onload=()=>resolve(String(reader.result).split(',')[1]||'');reader.onerror=()=>reject(new Error('invalid_import_file'));reader.readAsDataURL(file)});
    attempt.current={org,format,data,key:crypto.randomUUID()};
   }
   const a=attempt.current;const result=await api<{count:number}>('/inventory/import',{org_id:a.org,format:a.format,data:a.data,request_key:a.key,preview});
   if(preview)setCount(result.count);else {setDone(result.count);setCount(null);setFile(null);attempt.current=null;onDirty(false);onSaved()}
  }catch(e){if((e as {status?:number})?.status===401)onSessionLost();const m=(e as Error).message;setError(m==='invalid_import_row'?tr('Некорректные данные в строке: ','Invalid data in row: ')+((e as {row?:string}).row||'—'):m==='invalid_import_file'?tr('Некорректный файл, заголовки или превышен лимит.','Invalid file, headers or size limit.'):tr('Не удалось выполнить операцию.','Operation failed.'))}finally{setBusy(false)}
 }
 return <dialog ref={dialog} className="inv-dialog" onCancel={e=>{e.preventDefault();close()}} aria-labelledby="inv-exchange-title"><div className="inv-dialog-head"><h2 id="inv-exchange-title">{tr('Импорт / экспорт','Import / export')}</h2><button aria-label={tr('Закрыть','Close')} disabled={busy} onClick={close}>×</button></div><div className="inv-dialog-body"><fieldset className="inv-fieldset" disabled={busy}><label>{tr('Организация','Organization')}<select id="inv-exchange-org" value={org} onChange={e=>{setOrg(e.target.value);reset(null)}}><option value="">{tr('Выберите','Select')}</option>{orgs.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}</select></label><h3>{tr('Экспорт списка','Export list')}</h3><p className="muted">{tr('До 1000 активных самостоятельных карточек, без состава оборудования, выбывших активов, истории и справочных связей.','Up to 1000 active standalone cards, excluding assemblies, disposed assets, history and directory links.')}</p><div className="row-actions">{['csv','xlsx'].map(format=><button type="button" key={format} disabled={!org} onClick={()=>download(format)}>{format.toUpperCase()}</button>)}</div>{allowed&&<><h3>{tr('Импорт новых карточек','Import new cards')}</h3><label>{tr('Файл CSV или XLSX','CSV or XLSX file')}<input key={org+':'+String(done)} id="inv-exchange-file" type="file" accept=".csv,.xlsx" onChange={e=>reset(e.target.files?.[0]||null)}/></label><p className="muted">{tr('Одна таблица до 1000 строк, заголовки name и kind обязательны. Используйте экспорт как шаблон. Существующие карточки не изменяются. Коды типов: server, pc, network, peripheral, vm, software, component. Даты: ГГГГ-ММ-ДД.','One sheet, up to 1000 rows; name and kind headers are required. Use export as a template. Existing cards are not updated. Kinds: server, pc, network, peripheral, vm, software, component. Dates: YYYY-MM-DD.')}</p></>}{error&&<p role="alert" className="error">{error}</p>}{count!==null&&<p role="status">{tr('Готово к созданию: ','Ready to create: ')}{count}</p>}{done!==null&&<p role="status">{tr('Создано: ','Created: ')}{done}</p>}</fieldset></div><div className="inv-dialog-actions"><button disabled={busy} onClick={close}>{tr('Закрыть','Close')}</button>{allowed&&<><button id="inv-exchange-preview" disabled={busy||!file||!org} onClick={()=>run(true)}>{tr('Проверить','Validate')}</button><button id="inv-exchange-import" className="primary" disabled={busy||count===null||!file||!org} onClick={()=>run(false)}>{tr('Импортировать','Import')}</button></>}</div></dialog>
}
