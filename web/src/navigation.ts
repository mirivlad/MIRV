import {useEffect,useRef,useState} from 'react';

export type Page='overview'|'organizations'|'settings'|'runbooks'|'accounts'|'directory'|'vault'|'inventory'|'stock'|'agents'|'agent'|'agent-keys'|'agent-install'|'agent-schedules'|'agent-requests'|'agent-import'|'agent-discovered';
export type DirectoryKind='staff'|'department'|'location';
export type RunbookRoute={screen:'catalog'|'list'|'read'|'edit';collection:string;document:string;archive:boolean;query:string;collectionOffset:number;offset:number};
export const assetKinds=['server','pc','network','peripheral','vm','software','component'] as const;
export const assetAllocations=['service','warehouse','reserve','repair'] as const;
export type AssetKind=typeof assetKinds[number];
export type AssetAllocation=typeof assetAllocations[number];
export type InventoryRoute={asset:string;kind:AssetKind|'';allocation:AssetAllocation|'';query:string;offset:number;history:boolean;historyOffset:number;materials?:boolean;material?:string;materialView?:'lots'|'history';low?:boolean};
export const emptyInventory=():InventoryRoute=>({asset:'',kind:'',allocation:'',query:'',offset:0,history:false,historyOffset:0});
export type Route={page:Page;scope:string;archive:boolean;kind:DirectoryKind;runbook:RunbookRoute;inventory:InventoryRoute;agentId:string;discoveredId:string};
const pages:Page[]=['overview','organizations','settings','runbooks','accounts','directory','vault','inventory','stock','agents','agent','agent-keys','agent-install','agent-schedules','agent-requests','agent-import','agent-discovered'];
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
export const emptyRunbook=():RunbookRoute=>({screen:'catalog',collection:'',document:'',archive:false,query:'',collectionOffset:0,offset:0});
export const pageRoute=(page:Page,scope='all',agentId=''):Route=>({page,scope,archive:false,kind:'staff',runbook:emptyRunbook(),inventory:emptyInventory(),agentId,discoveredId:''});
function id(value:string|null){return value&&uuid.test(value)?value:''}
function offset(value:string|null){const n=Number(value);return Number.isSafeInteger(n)&&n>=0&&n<=100000&&n%100===0?n:0}
export function parseRoute(hash:string):Route{
 const [name,query='']=hash.slice(2).split('?');
 const rawPage=hash.startsWith('#/')&&pages.includes(name as Page)?name as Page:'overview';
 const p=new URLSearchParams(query),raw=p.get('scope');
 const scope=id(raw)||(rawPage==='runbooks'&&raw==='outside'?'outside':['directory','inventory','stock'].includes(rawPage)&&raw==='unassigned'?'unassigned':'all');
 let page=rawPage;
 const result=pageRoute(page,scope);
 if(page==='agent'){
  const agentId=id(p.get('id'));
  if(agentId)result.agentId=agentId;
  else{page='agents';return pageRoute('agents','all')}
 }
 if(page==='agent-discovered')result.discoveredId=id(p.get('id'));
 if(page==='organizations'||page==='directory'){result.archive=p.get('archive')==='1';const kind=p.get('kind');if(kind==='department'||kind==='location')result.kind=kind}
 if(page==='inventory'||page==='stock'){
  const asset=id(p.get('asset')),k=p.get('type') as AssetKind,a=p.get('allocation') as AssetAllocation;
  result.archive=p.get('archive')==='1';
  result.inventory={asset,materials:page==='stock'&&p.get('mode')==='materials',material:page==='stock'&&p.get('mode')==='materials'?id(p.get('material')):'',materialView:p.get('view')==='history'?'history':'lots',low:p.get('low')==='1',kind:assetKinds.includes(k)?k:'',allocation:assetAllocations.includes(a)&&(page!=='stock'||a==='warehouse'||a==='reserve')?a:'',query:Array.from(p.get('q')||'').slice(0,255).join(''),offset:offset(p.get('offset')),history:!!asset&&p.get('view')==='history',historyOffset:asset?offset(p.get('historyOffset')):0};
 }
 if(page==='runbooks'){
  const document=id(p.get('document')),collection=id(p.get('collection')),requested=p.get('screen');
  const screen=requested==='list'?'list':requested==='read'&&document?'read':requested==='edit'&&(document||collection)?'edit':'catalog';
  result.runbook={screen,collection,document,archive:p.get('archive')==='1',query:(p.get('q')||'').slice(0,512),collectionOffset:offset(p.get('collections')),offset:offset(p.get('offset'))};
 }
 return result;
}
export function routeHash(route:Route){
 const params=new URLSearchParams();
 if(['organizations','directory','runbooks','vault','inventory','stock'].includes(route.page)&&route.scope!=='all')params.set('scope',route.scope);
 if(route.page==='agent'&&route.agentId)params.set('id',route.agentId);
 if(route.page==='agent-discovered'&&route.discoveredId)params.set('id',route.discoveredId);
 if(['organizations','directory','inventory','stock'].includes(route.page)&&route.archive)params.set('archive','1');
 if(route.page==='directory'&&route.kind!=='staff')params.set('kind',route.kind);
 if(route.page==='inventory'||route.page==='stock'){
  const r=route.inventory;
  if(route.page==='stock'&&r.materials){params.set('mode','materials');if(r.material){params.set('material',r.material);if(r.materialView==='history')params.set('view','history')}if(r.low)params.set('low','1')}
  if(r.kind)params.set('type',r.kind);
  if(r.allocation)params.set('allocation',r.allocation);
  if(r.query)params.set('q',r.query);
  if(r.offset)params.set('offset',String(r.offset));
  if(r.asset){params.set('asset',r.asset);if(r.history){params.set('view','history');if(r.historyOffset)params.set('historyOffset',String(r.historyOffset))}}
 }
 if(route.page==='runbooks'){
  const r=route.runbook;
  if(r.screen!=='catalog')params.set('screen',r.screen);
  if(r.collection)params.set('collection',r.collection);
  if(r.document)params.set('document',r.document);
  if(r.archive)params.set('archive','1');
  if(r.query)params.set('q',r.query);
  if(r.collectionOffset)params.set('collections',String(r.collectionOffset));
  if(r.offset)params.set('offset',String(r.offset));
 }
 const query=params.toString();return '#/'+route.page+(query?'?'+query:'');
}
function routeIndex(state:unknown):number|null{
 const index=(state as {mirvIndex?:number}|null)?.mirvIndex;
 return Number.isSafeInteger(index)&&index!>=0?index!:null;
}
export function useNavigation(canLeave:()=>boolean){
 const [route,setRoute]=useState(()=>parseRoute(location.hash)),[restoreKey,setRestoreKey]=useState(0);
 const current=useRef(route),index=useRef(routeIndex(history.state)??0),restoring=useRef(false),guard=useRef(canLeave);
 guard.current=canLeave;
 function write(next:Route,replace=false,remount=false){
  const hash=routeHash(next);
  if(hash===routeHash(current.current)){if(remount)setRestoreKey(k=>k+1);return}
  if(!replace)index.current++;
  const state={mirvIndex:index.current},url=location.pathname+location.search+hash;
  if(replace)history.replaceState(state,'',url);else history.pushState(state,'',url);
  current.current=next;setRoute(next);if(remount)setRestoreKey(k=>k+1);
 }
 useEffect(()=>{
  history.replaceState({mirvIndex:index.current},'',location.pathname+location.search+routeHash(current.current));
  const pop=(event:PopStateEvent)=>{
   const next=parseRoute(location.hash),nextIndex=routeIndex(event.state);
   if(restoring.current){restoring.current=false;return}
   if(routeHash(next)===routeHash(current.current)){if(nextIndex!==null)index.current=nextIndex;return}
   if(!guard.current()){
    if(nextIndex!==null&&nextIndex!==index.current){restoring.current=true;history.go(index.current-nextIndex)}
    else history.replaceState({mirvIndex:index.current},'',location.pathname+location.search+routeHash(current.current));
    return;
   }
   index.current=nextIndex??index.current+1;
   if(nextIndex===null)history.replaceState({mirvIndex:index.current},'',location.pathname+location.search+routeHash(next));
   current.current=next;setRoute(next);setRestoreKey(k=>k+1);
  };
  window.addEventListener('popstate',pop);
  return()=>window.removeEventListener('popstate',pop);
 },[]);
 return {route,restoreKey,write,current};
}
