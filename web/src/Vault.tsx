import {useEffect,useState} from 'react';
import type {Lang} from './i18n';
type Provider={kind:'vaultwarden'|'openbao';origin:string};
type Api=<T>(path:string,body?:object)=>Promise<T>;
export default function Vault({api,lang,onSessionLost}:{api:Api;lang:Lang;onSessionLost:()=>void}){
 const ru=lang==='ru';
 const [items,setItems]=useState<Provider[]>([]),[loading,setLoading]=useState(true),[error,setError]=useState(false),[refresh,setRefresh]=useState(0);
 useEffect(()=>{let alive=true;setLoading(true);setError(false);api<Provider[]>('/vault/providers').then(x=>{if(alive){setItems(x);setLoading(false)}}).catch(e=>{if(alive){if(e.status===401)onSessionLost();else setError(true);setLoading(false)}});return()=>{alive=false}},[refresh]);
 return <section className="vault-page"><div className="kb-page-head"><div><h2>Vault</h2><p className="muted">{ru?'Независимые хранилища секретов. Доступ проверяется самим хранилищем.':'Independent secret stores. Each provider enforces its own access.'}</p></div><button onClick={()=>setRefresh(x=>x+1)}>{ru?'Обновить':'Refresh'}</button></div>
 {loading?<p>{ru?'Загрузка…':'Loading…'}</p>:error?<p role="alert" className="error">{ru?'Не удалось загрузить настройки.':'Could not load configuration.'}</p>:<div className="settings-grid">{(['vaultwarden','openbao'] as const).map(kind=>{const item=items.find(x=>x.kind===kind);return <section className="panel padded" key={kind}><h2>{kind==='vaultwarden'?'Vaultwarden':'OpenBao'}</h2><p className="muted">{kind==='vaultwarden'?(ru?'Пароли и учётные данные для администраторов.':'Passwords and credentials for administrators.'):(ru?'Необязательное хранилище машинных секретов.':'Optional machine secrets store.')}</p>{item?<><p className="vault-origin">{item.origin}</p><a href={item.origin} target="_blank" rel="noopener noreferrer">{ru?'Открыть хранилище ↗':'Open vault ↗'}</a></>:<p className="muted">{ru?'Не настроено.':'Not configured.'} <code>{kind==='vaultwarden'?'MIRV_VAULTWARDEN_ORIGIN':'MIRV_OPENBAO_ORIGIN'}</code></p>}</section>})}</div>}
 <p className="muted">{ru?'M.I.R.V. не читает и не хранит секреты. Ссылки на конкретные записи пока не включены.':'M.I.R.V. does not read or store secrets. Individual item links are not enabled yet.'}</p></section>
}
