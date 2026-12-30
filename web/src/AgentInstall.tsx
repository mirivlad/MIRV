import {useEffect,useMemo,useRef,useState} from 'react';
import type {Lang} from './i18n';
import {errCode,errText,isAdmin} from './agentCommon';
import type {Api,CreatedKey,Org,User} from './agentCommon';
import {copyText} from './AgentKeys';
import './agent.css';

type DownloadOption={id:string;os:string;arch:string;format:string;available:boolean;version:string;href:string};
type InstallOptions={server_url:string;version:string;downloads:DownloadOption[]};

const text={
 ru:{title:'Установка агента',
 hint:'Готовые пакеты с уже встроенным адресом сервера. По умолчанию агент регистрируется без ключа и появляется в очереди ожидающих одобрения; ключ нужен только для автоматической регистрации.',
 server:'Сервер',version:'Версия',loading:'Загрузка…',loadingOptions:'Загрузка вариантов установки…',noPublished:'Пакеты ещё не опубликованы на этом сервере.',
 pendingTitle:'Регистрация без ключа (по умолчанию)',pendingDesc:'Linux: apt install ./agent.deb или менеджер пакетов (RPM: rpm -i ...). Windows: запустите скачанный EXE или MSI и подтвердите повышение прав. Служба запускается автоматически и включается в автозагрузку, консоль и дополнительные вопросы не требуются. После установки одобрите агента в очереди и выберите организацию.',
 windowsTitle:'Windows',linuxTitle:'Linux',downloadPending:'Скачать',modePending:'Ожидает одобрения',modeAuto:'Автоматическая регистрация',
 autoTitle:'Автоматическая регистрация по ключу',autoDesc:'Необязательный режим: ключ встроен только в скачиваемый пакет и не передаётся в URL, логах или общем кеше. После первой регистрации ключ не используется.',
 autoNoKey:'Создайте ключ регистрации, чтобы скачать настроенный пакет для автоматической регистрации.',goKeys:'К ключам регистрации',
 existingKeyHint:'Или введите ранее сохранённый действующий ключ, чтобы скачать пакет для автоматической регистрации.',existingKeyLabel:'Секрет ключа регистрации',existingKeyOrg:'Организация (для ключа экземпляра)',existingKeyOrgAuto:'Определить по ключу',existingKeyNotStored:'Секрет не сохраняется в браузере, не попадает в URL и передаётся только в защищённом POST.',
 keyLabel:'Ключ',keyWarning:'Ключ регистрации — секрет. Не публикуйте его в логах, тикетах или переписке.',
 org:'Организация для автоматической регистрации',chooseOrg:'Выберите организацию',downloadAuto:'Скачать с ключом',downloading:'Скачивание…',downloadFailed:'Не удалось скачать пакет',
 extraTitle:'Дополнительные варианты: Shell и PowerShell',extraDesc:'Ручные команды для Linux и Windows. Основной способ — готовые пакеты выше.',
 shell:'Linux shell',powershell:'Windows PowerShell',copy:'Копировать',copied:'Скопировано',copyUnavailable:'Не удалось скопировать — выделите текст вручную',
 keylessCommands:'Без ключа',autoCommands:'С ключом (автоматическая регистрация)',
 labels:{'windows-exe':'Windows EXE (modern + legacy)','windows-msi-modern':'Windows MSI · modern','windows-msi-legacy':'Windows MSI · legacy','linux-deb-amd64':'Linux DEB · amd64','linux-deb-arm64':'Linux DEB · arm64','linux-rpm-amd64':'Linux RPM · amd64','linux-rpm-arm64':'Linux RPM · arm64'}},
 en:{title:'Agent installation',
 hint:'Ready packages with the server URL already embedded. By default an agent registers without a key and appears in the pending approval queue; a key is needed only for automatic registration.',
 server:'Server',version:'Version',loading:'Loading…',loadingOptions:'Loading installation options…',noPublished:'Packages are not published on this server yet.',
 pendingTitle:'Keyless registration (default)',pendingDesc:'Linux: apt install ./agent.deb or the package manager (RPM: rpm -i ...). Windows: run the downloaded EXE or MSI and confirm elevation. The service starts automatically and is enabled at boot; no console or extra questions are required. After installation approve the agent in the queue and choose an organization.',
 windowsTitle:'Windows',linuxTitle:'Linux',downloadPending:'Download',modePending:'Pending approval',modeAuto:'Automatic registration',
 autoTitle:'Automatic registration with a key',autoDesc:'Optional mode: the key is embedded only into the downloaded package and is never placed in a URL, logs or shared cache. After the first registration the key is no longer used.',
 autoNoKey:'Create a registration key to download a package preconfigured for automatic registration.',goKeys:'Registration keys',
 existingKeyHint:'Or enter a previously saved active registration key to download a package for automatic registration.',existingKeyLabel:'Registration key secret',existingKeyOrg:'Organization (for an instance key)',existingKeyOrgAuto:'Resolve from key',existingKeyNotStored:'The secret is not stored in the browser, is never placed in a URL and is sent only in a protected POST.',
 keyLabel:'Key',keyWarning:'The registration key is a secret. Do not put it in logs, tickets or chat.',
 org:'Organization for automatic registration',chooseOrg:'Select an organization',downloadAuto:'Download with key',downloading:'Downloading…',downloadFailed:'Could not download the package',
 extraTitle:'Extra options: Shell and PowerShell',extraDesc:'Manual commands for Linux and Windows. Ready packages above are the primary method.',
 shell:'Linux shell',powershell:'Windows PowerShell',copy:'Copy',copied:'Copied',copyUnavailable:'Could not copy — select the text manually',
 keylessCommands:'Without key',autoCommands:'With key (automatic registration)',
 labels:{'windows-exe':'Windows EXE (modern + legacy)','windows-msi-modern':'Windows MSI · modern','windows-msi-legacy':'Windows MSI · legacy','linux-deb-amd64':'Linux DEB · amd64','linux-deb-arm64':'Linux DEB · arm64','linux-rpm-amd64':'Linux RPM · amd64','linux-rpm-arm64':'Linux RPM · arm64'}}
};

function shellQuote(value:string){return "'"+value.replaceAll("'","'\\''")+"'"}

export function AgentInstall({api,orgs,user,lang,createdKey,onNavigate}:{api:Api;orgs:Org[];user:User;lang:Lang;createdKey:CreatedKey|null;onNavigate:(page:'agent-keys')=>void}){
 const t=text[lang],ru=lang==='ru';
 const [options,setOptions]=useState<InstallOptions|null>(null),[loading,setLoading]=useState(true),[error,setError]=useState<string>('');
 const [busy,setBusy]=useState(''),[notice,setNotice]=useState(''),[downloadError,setDownloadError]=useState('');
 const [existingKey,setExistingKey]=useState(''),[existingOrg,setExistingOrg]=useState('');
 const [tab,setTab]=useState<'shell'|'powershell'>('shell'),[extraMode,setExtraMode]=useState<'keyless'|'auto'>('keyless');
 const selectableOrgs=user.instance_admin?orgs:orgs.filter(isAdmin);
 const [autoOrg,setAutoOrg]=useState('');
 const initializedOrg=useRef(false);
 useEffect(()=>{
  let alive=true;setLoading(true);setError('');
  api<InstallOptions>('/mirv-agent/install-options').then(x=>{if(alive){setOptions(x);setLoading(false)}}).catch(e=>{if(alive){setError(errCode(e));setLoading(false)}});
  return()=>{alive=false};
 },[api]);
 useEffect(()=>{
  if(initializedOrg.current)return;
  if(createdKey){setAutoOrg(createdKey.org_id||'');initializedOrg.current=true}
  else if(selectableOrgs.length){setAutoOrg(selectableOrgs[0].id);initializedOrg.current=true}
 },[createdKey,selectableOrgs]);
 useEffect(()=>{setExtraMode(createdKey?'auto':'keyless')},[createdKey]);
 const available=useMemo(()=>options?.downloads.filter(d=>d.available)||[],[options]);
 const windows=available.filter(d=>d.os==='windows');
 const linux=available.filter(d=>d.os==='linux');
 const server=options?.server_url||'';
 const keylessShell=server?`curl -fsSL ${shellQuote(server+'/api/v1/mirv-agent/artifacts/install.sh')} | sh -s -- --url ${shellQuote(server)}`:'';
 const keylessPS=server?`Invoke-WebRequest ${shellQuote(server+'/api/v1/mirv-agent/artifacts/install.ps1')} -OutFile install.ps1; .\\install.ps1 -ServerUrl ${shellQuote(server)}`:'';
 const autoCommands=createdKey?.install_commands||{};
 const command=extraMode==='auto'?(autoCommands[tab]||''):(tab==='shell'?keylessShell:keylessPS);
 const manualKey=existingKey.trim();
 const autoKey=createdKey?createdKey.secret:manualKey;
 const autoOrgValue=createdKey?autoOrg:existingOrg;
 const autoReady=createdKey?(createdKey.scope==='instance'?!!autoOrg:true):!!manualKey;
 async function downloadAuto(opt:DownloadOption){
  if(!autoKey||!autoReady||busy)return;
  setBusy(opt.id);setDownloadError('');setNotice('');
  try{
   const payload:Record<string,string>={variant:opt.id,key:autoKey};
   if(autoOrgValue)payload.org_id=autoOrgValue;
   const response=await fetch('/api/v1/agents/install-packages',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-MIRV-CSRF':'1'},body:JSON.stringify(payload)});
   if(!response.ok){
    let code='unavailable';
    try{const body=await response.json();if(body&&typeof body.error==='string')code=body.error}catch{}
    throw new Error(code);
   }
   const blob=await response.blob();
   const disposition=response.headers.get('Content-Disposition')||'';
   const match=/filename="([^"]+)"/.exec(disposition);
   const filename=match?match[1]:`mirv-agent-${opt.id}-auto`;
   const url=URL.createObjectURL(blob),a=document.createElement('a');
   a.href=url;a.download=filename;document.body.appendChild(a);a.click();a.remove();
   setTimeout(()=>URL.revokeObjectURL(url),0);
  }catch(e){const code=errCode(e);setDownloadError(['invalid_input','unauthenticated','rate_limited','forbidden','not_found','invalid_registration_key','organization_required','organization_archived'].includes(code)?code:'download_failed');}
  finally{setBusy('')}
 }
 const label=(id:string)=>(t.labels as Record<string,string>)[id]||id;
 const renderDownload=(opt:DownloadOption,auto:boolean)=><div className="agent-install-download" key={(auto?'auto-':'pending-')+opt.id} data-install-option={opt.id} data-install-mode={auto?'auto':'pending'}>
  <div><strong>{label(opt.id)}</strong><div className="muted">{opt.os} · {opt.arch} · v{opt.version} · {auto?t.modeAuto:t.modePending}</div></div>
  {auto?<button type="button" className="primary" data-install-download={opt.id} disabled={!autoReady||busy===opt.id} onClick={()=>void downloadAuto(opt)}>{busy===opt.id?t.downloading:t.downloadAuto}</button>
   :<a className="button secondary" href={opt.href} download data-install-download={opt.id}>{t.downloadPending}</a>}
 </div>;
 return <div className="agents-page agent-install">
  <div className="agent-page-head"><div><h1>{t.title}</h1></div></div>
  <p className="agent-hint">{t.hint}</p>
  {options&&<p className="muted agent-install-meta">{t.server}: <code className="agent-mono">{options.server_url}</code>{options.version?<> · {t.version}: <strong>{options.version}</strong></>:null}</p>}
  {error&&<p className="error" role="alert">{errText({message:error},lang)}</p>}
  {downloadError&&<p className="error" role="alert" id="agent-install-download-error">{errText({message:downloadError},lang)}</p>}
  {loading?<p className="muted" role="status">{t.loadingOptions}</p>:!available.length?<section className="panel padded"><p className="muted">{t.noPublished}</p></section>:<>
   <section className="panel padded agent-install-mode" id="agent-install-pending">
    <h2>{t.pendingTitle}</h2>
    <p className="muted">{t.pendingDesc}</p>
    <div className="agent-install-platforms">
     <div><h3>{t.windowsTitle}</h3>{windows.map(d=>renderDownload(d,false))}</div>
     <div><h3>{t.linuxTitle}</h3>{linux.map(d=>renderDownload(d,false))}</div>
    </div>
   </section>
   <section className="panel padded agent-install-mode" id="agent-install-auto">
    <h2>{t.autoTitle}</h2>
    <p className="muted">{t.autoDesc}</p>
    {createdKey?<>
     <p className="muted">{t.keyLabel}: <strong>{createdKey.label}</strong> · {t.keyWarning}</p>
     {createdKey.scope==='instance'?<label className="agent-field">{t.org}<select id="agent-install-auto-org" value={autoOrg} onChange={e=>{setAutoOrg(e.target.value);setDownloadError('')}}>
      {!autoOrg&&<option value="">{t.chooseOrg}</option>}
      {selectableOrgs.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}
     </select></label>:<p className="muted">{t.org}: {orgs.find(o=>o.id===createdKey.org_id)?.name||createdKey.org_id||'—'}</p>}
    </>:<>
     <p className="muted">{t.existingKeyHint}</p>
     <label className="agent-field">{t.existingKeyLabel}<input id="agent-install-existing-key" type="password" autoComplete="off" spellCheck={false} maxLength={256} value={existingKey} onChange={e=>{setExistingKey(e.target.value);setDownloadError('')}}/></label>
     <label className="agent-field">{t.existingKeyOrg}<select id="agent-install-existing-org" value={existingOrg} onChange={e=>{setExistingOrg(e.target.value);setDownloadError('')}}>
      <option value="">{t.existingKeyOrgAuto}</option>
      {selectableOrgs.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}
     </select></label>
     <p className="muted">{t.existingKeyNotStored}</p>
     <button type="button" id="agent-install-goto-keys" onClick={()=>onNavigate('agent-keys')}>{t.goKeys}</button>
    </>}
    <div className="agent-install-platforms">
     <div><h3>{t.windowsTitle}</h3>{windows.map(d=>renderDownload(d,true))}</div>
     <div><h3>{t.linuxTitle}</h3>{linux.map(d=>renderDownload(d,true))}</div>
    </div>
   </section>
  </>}
  {options&&<section className="panel padded" id="agent-install-extra">
   <h2>{t.extraTitle}</h2>
   <p className="muted">{t.extraDesc}</p>
   {createdKey&&<div className="agent-tabs" role="tablist" aria-label={t.autoCommands}>
    <button type="button" role="tab" id="agent-install-command-keyless" aria-selected={extraMode==='keyless'} onClick={()=>setExtraMode('keyless')}>{t.keylessCommands}</button>
    <button type="button" role="tab" id="agent-install-command-auto" aria-selected={extraMode==='auto'} onClick={()=>setExtraMode('auto')}>{t.autoCommands}</button>
   </div>}
   <div className="agent-tabs" role="tablist" aria-label={t.extraTitle}>
    <button type="button" role="tab" id="agent-install-tab-shell" aria-selected={tab==='shell'} onClick={()=>setTab('shell')}>{t.shell}</button>
    <button type="button" role="tab" id="agent-install-tab-powershell" aria-selected={tab==='powershell'} onClick={()=>setTab('powershell')}>{t.powershell}</button>
   </div>
   <pre className="agent-command" id="agent-install-command">{command}</pre>
   <div className="agent-row-actions"><button type="button" id="agent-install-copy" onClick={()=>void copyText(command,setNotice,t.copied)}>{t.copy}</button></div>
   {notice&&<p className="notice" role="status" id="agent-install-notice">{notice}</p>}
  </section>}
 </div>;
}
