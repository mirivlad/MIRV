import {useEffect,useRef,useState} from 'react';
let serial=0;
export default function RunbookDiagram({source,lang}:{source:string;lang:'ru'|'en'}){
 const [url,setUrl]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState(false);
 const objectURL=useRef(''),generation=useRef(0);
 useEffect(()=>()=>{generation.current++;if(objectURL.current)URL.revokeObjectURL(objectURL.current);objectURL.current=''},[source]);
 useEffect(()=>{setUrl('');setError(false);setBusy(false)},[source]);
 async function draw(){
  if(busy)return;
  setBusy(true);setError(false);const current=++generation.current;
  try{
   if(source.length>8192||/%%\s*\{|^\s*---|^\s*click\b/im.test(source))throw new Error('Unsupported diagram options');
   const {default:mermaid}=await import('mermaid');
   mermaid.initialize({startOnLoad:false,securityLevel:'strict',htmlLabels:false,theme:'neutral',maxTextSize:8192,maxEdges:150,suppressErrorRendering:true});
   const result=await mermaid.render('mirv-diagram-'+(++serial),source);
   if(current!==generation.current)return;
   if(objectURL.current)URL.revokeObjectURL(objectURL.current);
   objectURL.current=URL.createObjectURL(new Blob([result.svg],{type:'image/svg+xml'}));setUrl(objectURL.current);
  }catch{if(current===generation.current)setError(true)}
  finally{if(current===generation.current)setBusy(false)}
 }
 return <div className="kb-diagram">{url?<img alt={lang==='ru'?'Диаграмма Mermaid':'Mermaid diagram'} src={url}/>:<><pre><code>{source}</code></pre><button type="button" className="secondary" disabled={busy} onClick={()=>void draw()}>{busy?(lang==='ru'?'Построение…':'Rendering…'):(lang==='ru'?'Показать диаграмму':'Render diagram')}</button>{error&&<p role="alert" className="error">{lang==='ru'?'Диаграмма не построена. Проверьте синтаксис и ограничения.':'Diagram failed. Check syntax and limits.'}</p>}</>}</div>
}
