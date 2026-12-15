import {useEffect,useRef,useState} from 'react';
import {Crepe} from '@milkdown/crepe';
import {listenerConfigCtx} from '@milkdown/kit/plugin/listener';
import '@milkdown/crepe/theme/common/style.css';
import '@milkdown/crepe/theme/frame.css';

export default function RunbookVisual({value,onChange,onError,lang}:{value:string;onChange:(s:string)=>void;onError:()=>void;lang:'ru'|'en'}){
 const root=useRef<HTMLDivElement>(null),initial=useRef(value),change=useRef(onChange),error=useRef(onError);
 const [ready,setReady]=useState(false);
 change.current=onChange;error.current=onError;
 useEffect(()=>{
  if(!root.current)return;
  let alive=true,created=false;
  const failUpload=async()=>{throw new Error('Use the Runbooks attachment picker')};
  const crepe=new Crepe({root:root.current,defaultValue:initial.current,preserveSource:true,
   features:{[Crepe.Feature.Latex]:false,[Crepe.Feature.AI]:false,[Crepe.Feature.TopBar]:true,[Crepe.Feature.LinkTooltip]:false},
   featureConfigs:{[Crepe.Feature.ImageBlock]:{onUpload:failUpload,inlineOnUpload:failUpload,blockOnUpload:failUpload,
    proxyDomURL:url=>/^\/api\/v1\/runbooks\/attachment\/[a-f0-9-]{36}\?inline=1$/i.test(url)?url:''}}
  });
  crepe.editor.config(ctx=>ctx.set(listenerConfigCtx,{debounce:0}));
  crepe.on(listener=>listener.markdownUpdated((_ctx,markdown)=>{if(alive&&created)change.current(markdown)}));
  const pending=crepe.create().then(()=>{created=true;if(alive)setReady(true)}).catch(()=>{if(alive)error.current()});
  return()=>{alive=false;void pending.then(()=>crepe.destroy()).catch(()=>{})};
 },[]);
 return <div className="kb-visual" onPasteCapture={e=>{if(e.clipboardData.files.length){e.preventDefault();e.stopPropagation();error.current()}}} onDropCapture={e=>{if(e.dataTransfer.files.length){e.preventDefault();e.stopPropagation();error.current()}}} onClickCapture={e=>{const target=e.target as HTMLElement;if(target.closest('a')){e.preventDefault();e.stopPropagation()}}}>
 {!ready&&<p className="muted">{lang==='ru'?'Загрузка редактора…':'Loading editor…'}</p>}<div ref={root} />
 </div>
}
