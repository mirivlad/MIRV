import {useEffect,useRef,useState} from 'react';
import type {Lang} from './i18n';
import type {VaultEntry} from './VaultRecord';
type Api=<T>(path:string,body?:object)=>Promise<T>;
export default function VaultPicker({api,org,lang,onPick,onClose,onSessionLost}:{api:Api;org:string;lang:Lang;onPick:(id:string)=>void;onClose:()=>void;onSessionLost:()=>void}){
 const ru=lang==='ru',dialog=useRef<HTMLDialogElement>(null);
 const [rows,setRows]=useState<VaultEntry[]>([]),[offset,setOffset]=useState(0),[loading,setLoading]=useState(true),[error,setError]=useState(false);
 useEffect(()=>{dialog.current?.showModal()},[]);
 useEffect(()=>{let live=true;setLoading(true);setError(false);setRows([]);api<VaultEntry[]>('/vault/catalog?org='+encodeURIComponent(org)+'&offset='+offset).then(x=>{if(live)setRows(x)}).catch(e=>{if(live){if((e as {status?:number}).status===401)onSessionLost();else setError(true)}}).finally(()=>{if(live)setLoading(false)});return()=>{live=false}},[org,offset]);
 return <dialog ref={dialog} className="kb-acl-dialog" onCancel={e=>{e.preventDefault();onClose()}}><h2>{ru?'Вставить ссылку на секрет':'Insert Vault reference'}</h2><p className="muted">{ru?'В документ попадёт только идентификатор. Доступ к значениям проверяется отдельно.':'Only an identifier is stored in the document. Reveal permissions are checked separately.'}</p>
 {loading?<p>{ru?'Загрузка…':'Loading…'}</p>:error?<p role="alert" className="error">{ru?'Vault недоступен или не настроен.':'Vault unavailable or not configured.'}</p>:<div className="kb-acl-users">{rows.length?rows.map(r=><div className="vault-field" key={r.id}><strong>{r.label}</strong><button type="button" onClick={()=>onPick(r.id)}>{ru?'Вставить':'Insert'}</button></div>):<p>{ru?'Нет доступных карточек.':'No accessible records.'}</p>}</div>}
 <div className="kb-toolbar"><button disabled={loading||!offset} onClick={()=>setOffset(x=>x-100)}>{ru?'Назад':'Previous'}</button><button disabled={loading||rows.length<100||offset>=100000} onClick={()=>setOffset(x=>x+100)}>{ru?'Далее':'Next'}</button></div><div className="dialog-actions"><button onClick={onClose}>{ru?'Закрыть':'Close'}</button></div></dialog>
}
