import {useEffect,useRef,useState} from 'react';
import type {FormEvent} from 'react';
import type {Lang} from './i18n';
type Api=<T>(path:string,body?:object)=>Promise<T>;
type Field={name:string;value:string};
export type VaultEntry={id:string;label:string;revision:number;acl_version:number;permissions:number;updated_at:string};
type Mode='create'|'replace'|'view';
export default function VaultRecord({api,org,entry,mode,lang,onClose,onSaved,onSessionLost,documentId}:{api:Api;org:string;entry?:VaultEntry;documentId?:string;mode:Mode;lang:Lang;onClose:()=>void;onSaved:()=>void;onSessionLost:()=>void}){
 const ru=lang==='ru',read=mode==='view';
 const dialog=useRef<HTMLDialogElement>(null),live=useRef(false),id=useRef(entry?.id||crypto.randomUUID());
 const [label,setLabel]=useState(entry?.label||''),[fields,setFields]=useState<Field[]>(read?[]:[{name:'login',value:''},{name:'password',value:''}]);
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState(''),[shown,setShown]=useState<number[]>([]);
 useEffect(()=>{live.current=true;dialog.current?.showModal();const hide=()=>{if(document.visibilityState==='hidden'){setShown([]);if(read){live.current=false;setFields([]);onClose()}}};document.addEventListener('visibilitychange',hide);return()=>{live.current=false;document.removeEventListener('visibilitychange',hide)}},[]);
 function fail(e:unknown){if(!live.current)return;if((e as {status?:number}).status===401){onSessionLost();return}setError((e as {status?:number}).status===409?(ru?'Версия изменилась. Закройте окно и обновите список.':'Revision changed. Close and refresh.'):ru?'Операция не выполнена. Проверьте права и состояние Vault.':'Operation failed. Check permissions and Vault status.')}
 function close(){if(busy&&!read)return;live.current=false;setFields([]);setShown([]);onClose()}
 async function reveal(){if(!entry||busy)return;setBusy(true);setError('');try{const p=await api<{fields:Field[]}>('/vault/reveal',{org_id:org,id:entry.id,purpose:'view',...(documentId?{document_id:documentId}:{})});if(live.current){setFields(p.fields);setShown([])}}catch(e){fail(e)}finally{if(live.current)setBusy(false)}}
 async function copy(name:string){if(!entry||busy)return;setBusy(true);setError('');setNotice('');try{const p=await api<{fields:Field[]}>('/vault/reveal',{org_id:org,id:entry.id,purpose:'copy',...(documentId?{document_id:documentId}:{})});if(!live.current)return;const f=p.fields.find(x=>x.name===name);if(!f)throw new Error('missing');await navigator.clipboard.writeText(f.value);if(live.current)setNotice(ru?'Скопировано. Очистите буфер обмена после использования.':'Copied. Clear the clipboard after use.')}catch(e){fail(e)}finally{if(live.current)setBusy(false)}}
 async function save(e:FormEvent){e.preventDefault();if(read||busy)return;setBusy(true);setError('');try{await api('/vault/write',{org_id:org,id:id.current,label:label.trim(),revision:entry?.revision||0,fields});if(live.current){live.current=false;setFields([]);onSaved()}}catch(e){fail(e)}finally{if(live.current)setBusy(false)}}
 function change(i:number,k:keyof Field,v:string){setFields(a=>a.map((f,n)=>n===i?{...f,[k]:v}:f))}
 const title=read?entry?.label:mode==='create'?(ru?'Новая карточка':'New record'):(ru?'Заменить содержимое':'Replace contents');
 return <dialog ref={dialog} className="vault-record-dialog" onCancel={e=>{e.preventDefault();close()}}><form onSubmit={save} autoComplete="off"><h2>{title}</h2>
 {!read&&<><label>{ru?'Название карточки (без секретов)':'Record label (no secrets)'}<input required maxLength={255} value={label} onChange={e=>setLabel(e.target.value)}/></label>{mode==='replace'&&<p className="muted">{ru?'Все поля будут заменены новой версией. Старые значения не загружаются.':'All fields will be replaced in a new revision. Previous values are not loaded.'}</p>}</>}
 {read&&!fields.length&&<button type="button" className="primary" disabled={busy} onClick={()=>void reveal()}>{ru?'Раскрыть значения':'Reveal values'}</button>}
 {fields.map((f,i)=><div className="vault-field" key={i}>{read?<><strong>{f.name}</strong><div className="vault-value">{shown.includes(i)?f.value:'••••••••'}</div><div className="row-actions"><button type="button" onClick={()=>setShown(x=>x.includes(i)?x.filter(n=>n!==i):[...x,i])}>{shown.includes(i)?(ru?'Скрыть':'Hide'):(ru?'Показать':'Show')}</button><button type="button" disabled={busy} onClick={()=>void copy(f.name)}>{ru?'Копировать':'Copy'}</button></div></>:<><label>{ru?'Поле':'Field'}<input required maxLength={128} value={f.name} onChange={e=>change(i,'name',e.target.value)}/></label><label>{ru?'Значение':'Value'}<textarea rows={2} spellCheck={false} value={f.value} onChange={e=>change(i,'value',e.target.value)}/></label><button type="button" disabled={busy||fields.length===1} onClick={()=>setFields(a=>a.filter((_,n)=>n!==i))}>{ru?'Убрать поле':'Remove field'}</button></>}</div>)}
 {!read&&<button type="button" disabled={busy||fields.length>=64} onClick={()=>setFields(x=>[...x,{name:'',value:''}])}>{ru?'Добавить поле':'Add field'}</button>}
 {error&&<p role="alert" className="error">{error}</p>}{notice&&<p role="status">{notice}</p>}
 <div className="dialog-actions"><button type="button" disabled={busy&&!read} onClick={close}>{ru?'Закрыть':'Close'}</button>{!read&&<button className="primary" disabled={busy||!label.trim()}>{ru?'Сохранить':'Save'}</button>}</div>
 </form></dialog>
}
