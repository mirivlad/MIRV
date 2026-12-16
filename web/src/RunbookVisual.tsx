import {useEffect,useImperativeHandle,useRef,useState} from 'react';
import type {Ref,ReactNode} from 'react';
import {Crepe} from '@milkdown/crepe';
import {commandsCtx,editorViewCtx,parserCtx} from '@milkdown/kit/core';
import type {Ctx} from '@milkdown/kit/ctx';
import {listenerConfigCtx} from '@milkdown/kit/plugin/listener';
import {Slice} from '@milkdown/kit/prose/model';
import {TextSelection} from '@milkdown/kit/prose/state';
import {addBlockTypeCommand,codeBlockSchema,headingSchema,hrSchema,linkSchema,paragraphSchema,setBlockTypeCommand,toggleBlockquoteCommand,toggleBulletListCommand,toggleEmphasisCommand,toggleInlineCodeCommand,toggleOrderedListCommand,toggleStrongCommand} from '@milkdown/kit/preset/commonmark';
import {createTable,getGfmFormat,toggleStrikethroughCommand,toggleTaskListCommand} from '@milkdown/kit/preset/gfm';
import type {GfmFormat} from '@milkdown/kit/preset/gfm';
import '@milkdown/crepe/theme/common/style.css';
import '@milkdown/crepe/theme/frame.css';

const attachment=/^\/api\/v1\/runbooks\/attachment\/[a-f0-9-]{36}(?:\?inline=1)?$/i;
const vault=/^\/vault\/ref\/[a-f0-9-]{36}\/[a-f0-9-]{36}$/i;
const external=(url:string)=>{try{return /^https?:\/\//i.test(url)&&['http:','https:'].includes(new URL(url).protocol)&&!/\s/.test(url)}catch{return false}};
export type VisualHandle={markdown:()=>string|undefined;insertReference:(label:string,href:string,image?:boolean)=>boolean};
type Props={ref?:Ref<VisualHandle>;value:string;onChange:(s:string)=>void;onError:()=>void;lang:'ru'|'en';disabled:boolean;vaultEnabled:boolean;vaultHint:string;onVault:()=>void;attachmentEnabled:boolean;onAttachment:()=>void};

export default function RunbookVisual({ref,value,onChange,onError,lang,disabled,vaultEnabled,vaultHint,onVault,attachmentEnabled,onAttachment}:Props){
 const root=useRef<HTMLDivElement>(null),initial=useRef(value),change=useRef(onChange),error=useRef(onError),instance=useRef<Crepe|null>(null);
 const [ready,setReady]=useState(false),[format,setFormat]=useState<GfmFormat|null>(null);
 const [linkOpen,setLinkOpen]=useState(false),[linkText,setLinkText]=useState(''),[linkURL,setLinkURL]=useState(''),[linkError,setLinkError]=useState(false);
 const linkDialog=useRef<HTMLDialogElement>(null);
 const ru=lang==='ru',tr=(a:string,b:string)=>ru?a:b;
 change.current=onChange;error.current=onError;
 const locked=!ready||disabled;
 useEffect(()=>{
  if(!root.current)return;
  let alive=true,created=false;
  const failUpload=async()=>{error.current();throw new Error('Use the Runbooks attachment picker')};
  const crepe=new Crepe({root:root.current,defaultValue:initial.current,preserveSource:true,
   features:{[Crepe.Feature.Latex]:false,[Crepe.Feature.AI]:false,[Crepe.Feature.TopBar]:false,[Crepe.Feature.Toolbar]:false,[Crepe.Feature.BlockEdit]:false,[Crepe.Feature.LinkTooltip]:false},
   featureConfigs:{[Crepe.Feature.ImageBlock]:{onUpload:failUpload,inlineOnUpload:failUpload,blockOnUpload:failUpload,
    proxyDomURL:url=>attachment.test(url)&&url.endsWith('?inline=1')?url:''}}
  });
  crepe.editor.config(ctx=>ctx.set(listenerConfigCtx,{debounce:0}));
  crepe.on(listener=>listener.markdownUpdated((_ctx,markdown)=>{if(alive&&created)change.current(markdown)}).stateUpdated((ctx,state)=>{if(alive&&created)setFormat(getGfmFormat(ctx,state))}));
  const pending=crepe.create().then(()=>{created=true;if(alive){instance.current=crepe;setFormat(crepe.editor.action(getGfmFormat));setReady(true)}}).catch(()=>{if(alive)error.current()});
  return()=>{alive=false;instance.current=null;void pending.then(()=>crepe.destroy()).catch(()=>{})};
 },[]);
 useEffect(()=>{if(ready)instance.current?.setReadonly(disabled)},[ready,disabled]);
 useEffect(()=>{if(linkOpen)linkDialog.current?.showModal();else linkDialog.current?.close()},[linkOpen]);
 function run(action:(ctx:Ctx)=>unknown){
  if(locked||!instance.current)return;
  try{const c=instance.current;c.editor.action(ctx=>{action(ctx);ctx.get(editorViewCtx).focus();setFormat(getGfmFormat(ctx))});change.current(c.getMarkdown())}
  catch{error.current()}
 }
 // Insert a link at the end of a selection; regular link dialog can explicitly
 // replace a selected text range. External links never accept active schemes.
 function insertReference(label:string,href:string,image=false,replace=false):boolean{
  const c=instance.current;if(locked||!c||!label||!(external(href)||attachment.test(href)||vault.test(href))||(image&&(!attachment.test(href)||!href.endsWith('?inline=1'))))return false;
  try{
   const ok=c.editor.action(ctx=>{
    const v=ctx.get(editorViewCtx),s=v.state,sel=s.selection,pos=sel.to,at=s.doc.resolve(pos);
    if(!at.parent.isTextblock)return false;
    let tx=s.tr;
    if(image){
     // Parse only a known attachment path through the existing Markdown schema.
     // A closed slice allows a block image to split a paragraph without dropping text.
     const clean=label.replace(/[\[\]\\\r\n]/g,'_');
     const node=ctx.get(parserCtx)('!['+clean+']('+href+')');
     if(!node||!node.childCount)return false;
     tx=tx.replaceRange(pos,pos,new Slice(node.content,0,0));
    }else{
     const mark=linkSchema.type(ctx);
     if(!at.parent.type.allowsMarkType(mark)||(replace&&!sel.$from.sameParent(sel.$to)))return false;
     const from=replace?sel.from:pos;
     tx=tx.replaceWith(from,pos,s.schema.text(label,[mark.create({href,title:null})]));
     tx=tx.setSelection(TextSelection.create(tx.doc,from+label.length)).removeStoredMark(mark);
    }
    if(!tx.docChanged)return false;
    v.dispatch(tx.scrollIntoView());v.focus();setFormat(getGfmFormat(ctx));return true;
   });
   if(ok)change.current(c.getMarkdown());return ok;
  }catch{return false}
 }
 useImperativeHandle(ref,()=>({markdown:()=>instance.current?.getMarkdown(),insertReference:(label,href,image)=>insertReference(label,href,image)}));
 function openLink(){
  if(locked||!instance.current)return;
  const label=instance.current.editor.action(ctx=>{const s=ctx.get(editorViewCtx).state;return s.doc.textBetween(s.selection.from,s.selection.to,' ')});
  setLinkText(label);setLinkURL('');setLinkError(false);setLinkOpen(true);
 }
 const btn=(id:string,label:string,content:ReactNode,action:()=>void,active?:boolean,unavailable=false,hint?:string)=><button type="button" id={id} title={hint||label} aria-label={label} aria-pressed={active} disabled={locked||unavailable} onMouseDown={e=>e.preventDefault()} onClick={action}>{content}</button>;
 return <div className="kb-visual" onPasteCapture={e=>{if(e.clipboardData.files.length){e.preventDefault();e.stopPropagation();error.current()}}} onDropCapture={e=>{if(e.dataTransfer.files.length){e.preventDefault();e.stopPropagation();error.current()}}} onClickCapture={e=>{if(e.target instanceof Element&&e.target.closest('.ProseMirror a')){e.preventDefault();e.stopPropagation()}}}>
 <div className="kb-visual-toolbar" role="group" aria-label={tr('Форматирование','Formatting')}>
 <select id="kb-format-heading" aria-label={tr('Стиль абзаца','Paragraph style')} title={tr('Стиль абзаца','Paragraph style')} disabled={locked} value={format?.headingLevel??0} onChange={e=>{const level=Number(e.target.value);run(ctx=>ctx.get(commandsCtx).call(setBlockTypeCommand.key,level?{nodeType:headingSchema.type(ctx),attrs:{level}}:{nodeType:paragraphSchema.type(ctx)}))}}>
 <option value={0}>{tr('Абзац','Paragraph')}</option>{[1,2,3,4,5,6].map(n=><option key={n} value={n}>{tr('Заголовок','Heading')} {n}</option>)}</select>
 <div className="kb-format-group">
 {btn('kb-format-bold',tr('Полужирный','Bold'),<b>B</b>,()=>run(ctx=>ctx.get(commandsCtx).call(toggleStrongCommand.key)),!!format?.strong)}
 {btn('kb-format-italic',tr('Курсив','Italic'),<i>I</i>,()=>run(ctx=>ctx.get(commandsCtx).call(toggleEmphasisCommand.key)),!!format?.emphasis)}
 {btn('kb-format-strike',tr('Зачёркнутый','Strikethrough'),<s>S</s>,()=>run(ctx=>ctx.get(commandsCtx).call(toggleStrikethroughCommand.key)),!!format?.strikethrough)}
 {btn('kb-format-inline-code',tr('Встроенный код','Inline code'),<code>&lt;/&gt;</code>,()=>run(ctx=>ctx.get(commandsCtx).call(toggleInlineCodeCommand.key)),!!format?.inlineCode)}
 </div><div className="kb-format-group">
 {btn('kb-format-bullet',tr('Маркированный список','Bullet list'),'• ≡',()=>run(ctx=>ctx.get(commandsCtx).call(toggleBulletListCommand.key)),format?.list==='bullet')}
 {btn('kb-format-ordered',tr('Нумерованный список','Numbered list'),'1. ≡',()=>run(ctx=>ctx.get(commandsCtx).call(toggleOrderedListCommand.key)),format?.list==='ordered')}
 {btn('kb-format-task',tr('Список задач','Task list'),'☑ ≡',()=>run(ctx=>ctx.get(commandsCtx).call(toggleTaskListCommand.key)),format?.list==='task')}
 {btn('kb-format-quote',tr('Цитата','Quote'),'❝',()=>run(ctx=>ctx.get(commandsCtx).call(toggleBlockquoteCommand.key)),!!format?.blockquote)}
 {btn('kb-format-code',tr('Блок кода','Code block'),tr('Код','Code'),()=>run(ctx=>ctx.get(commandsCtx).call(setBlockTypeCommand.key,{nodeType:codeBlockSchema.type(ctx)})),format?.block==='code_block')}
 {btn('kb-format-hr',tr('Разделитель','Divider'),'—',()=>run(ctx=>ctx.get(commandsCtx).call(addBlockTypeCommand.key,{nodeType:hrSchema.type(ctx)})))}
 {btn('kb-format-table',tr('Таблица','Table'),tr('Таблица','Table'),()=>run(ctx=>ctx.get(commandsCtx).call(addBlockTypeCommand.key,{nodeType:createTable(ctx,3,3)})))}
 </div><div className="kb-format-group">
 {btn('kb-format-link',tr('Вставить ссылку','Insert link'),tr('Ссылка','Link'),openLink,!!format?.link)}
 {btn('kb-vault-link-visual',tr('Ссылка на секрет','Vault reference'),tr('Секрет','Secret'),onVault,undefined,!vaultEnabled,vaultHint)}
 {btn('kb-format-attachment',tr('Добавить вложение или изображение','Add attachment or image'),tr('Вложение','Attachment'),onAttachment,undefined,!attachmentEnabled,attachmentEnabled?undefined:tr('Сначала сохраните документ','Save the document first'))}
 </div></div>
 {!ready&&<p className="muted">{tr('Загрузка редактора…','Loading editor…')}</p>}<div ref={root}/>
 <dialog ref={linkDialog} onCancel={()=>setLinkOpen(false)} aria-labelledby="visual-link-title"><form onSubmit={e=>{e.preventDefault();if(!external(linkURL.trim())||!insertReference(linkText.trim()||linkURL.trim(),linkURL.trim(),false,true)){setLinkError(true);return}setLinkOpen(false)}}>
 <h2 id="visual-link-title">{tr('Вставить ссылку','Insert link')}</h2><label>{tr('Текст ссылки','Link text')}<input id="kb-visual-link-text" maxLength={512} value={linkText} onChange={e=>setLinkText(e.target.value)}/></label>
 <label>URL<input id="kb-visual-link-url" type="url" required maxLength={2048} placeholder="https://…" value={linkURL} onChange={e=>{setLinkURL(e.target.value);setLinkError(false)}}/></label>
 {linkError&&<p className="error" role="alert">{tr('Используйте HTTP(S) и обычный текстовый абзац.','Use HTTP(S) and a regular text paragraph.')}</p>}
 <div className="dialog-actions"><button type="button" onClick={()=>setLinkOpen(false)}>{tr('Отмена','Cancel')}</button><button className="primary" type="submit">{tr('Вставить','Insert')}</button></div></form></dialog>
 </div>
}
