import {useEffect,useState} from 'react';
import type {API} from './Inventory';
import type {Lang} from './i18n';
type Item={id:string;org_id:string|null;name:string;license_until:string};
export default function ExpiringSoftware({api,orgs,lang,onOpen}:{api:API;orgs:{id:string;name:string}[];lang:Lang;onOpen:(id:string)=>void}){
 const [items,setItems]=useState<Item[]>([]),[expanded,setExpanded]=useState(false);
 const ru=lang==='ru';
 useEffect(()=>{let active=true;api<Item[]>('/inventory/software/expiring').then(r=>{if(active)setItems(r)}).catch(()=>{if(active)setItems([])});return()=>{active=false}},[api]);
 if(!items.length)return null;
 return <section className="panel stock-overview" aria-label={ru?'Сроки лицензий':'License expiry'}><div className="stock-overview-head"><h2>{ru?'Лицензии: срок истёк или истекает':'Expired or expiring licenses'}</h2>{items.length>5&&<button onClick={()=>setExpanded(v=>!v)}>{expanded?(ru?'Свернуть':'Collapse'):(ru?'Показать все':'Show all')}</button>}</div>{items.slice(0,expanded?100:5).map(i=><div className="stock-overview-row" key={i.id}><div><button className="inv-asset-link" onClick={()=>onOpen(i.id)}>{i.name}</button><small>{orgs.find(o=>o.id===i.org_id)?.name||(i.org_id?'':(ru?'Без организации':'Unassigned'))}</small></div><strong>{i.license_until}</strong></div>)}</section>
}
