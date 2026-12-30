import type {Lang} from './i18n';

export type Ident={kind:string;value:string;strength:string;source_key?:string};
export type Match={id:string;asset_id:string|null;asset_name?:string;match_type:string;created_at?:string};
export type Candidate={asset_id:string;id?:string;name:string;inventory_number?:string;serial_number?:string;accounting?:string;archived_at?:string;kind?:string;reason?:string;version?:number};
export type LinkedAsset={id:string;name:string;inventory_number?:string;serial_number?:string;accounting?:string;kind?:string;archived_at?:string|null;disposition?:string;version?:number;manufacturer?:string;department_name?:string;location_name?:string;user_name?:string;responsible_name?:string};
export type Component={
 id:string;entity_kind:string;facts:Record<string,unknown>;match_state:string;manual_action?:string;version:number;
 class?:'internal'|'peripheral'|'virtual';peripheral_kind?:string;first_seen_at?:string;last_seen_at?:string;
 identifiers:Ident[];matches:Match[];candidates:Candidate[];
};
export type Disc={id:string;org_id?:string;observation_id:string;asset_id?:string|null;asset_name?:string|null;kind:string;severity:string;status:string;details:Record<string,unknown>;version:number;created_at:string;component?:string;hostname?:string};
export type Sugg={id:string;org_id:string;observation_id:string;serial_normalized:string;candidate_asset_id?:string|null;candidate_asset_name?:string|null;candidate_stock_item_id?:string|null;candidate_stock_item_name?:string|null;candidate_quantity?:string|null;status:string;version:number;details:Record<string,unknown>;hostname?:string;component?:string};
export type InvSugg={id:string;org_id:string;system_observation_id:string;component_observation_id?:string|null;operation:'install_asset'|'move_component'|'accept_component'|'remove_component';asset_id?:string|null;asset_name?:string|null;asset_serial_number?:string|null;source_host_id?:string|null;source_host_name?:string|null;target_host_id?:string|null;target_host_name?:string|null;status:string;version:number;details:Record<string,unknown>;created_at:string;updated_at:string;hostname?:string;component?:string};
export type SystemRow={
 id:string;org_id:string;agent_id?:string|null;agent_hostname?:string|null;snapshot_id:string;snapshot_sample_id?:string;
 source:string;hostname:string;display_name?:string;os?:string;os_version?:string;arch:string;manufacturer?:string;model?:string;
 facts:Record<string,unknown>;match_state:string;manual_action?:string;primary_adopted_at?:string|null;primary_adopted?:boolean;
 version:number;first_seen_at:string;last_seen_at:string;collected_at?:string;linked_asset?:LinkedAsset|null;
 strong_identifiers:Ident[];has_strong_id:boolean;strong_state?:string;component_count:number;peripheral_count:number;
 discrepancy_count:number;open_discrepancy_count:number;
};
export type Detail=SystemRow&{
 entity_kind:string;linked_asset?:LinkedAsset|null;agent?:{id:string;hostname:string;os:string;arch:string;agent_version?:string;last_seen_at?:string}|null;
 components:Component[];card_candidates:Candidate[];context_discrepancies:Disc[];
 identifiers:Ident[];strong_identifiers:Ident[];facts:Record<string,unknown>;
 matches:Match[];candidates:Candidate[];discrepancies:Disc[];stock_suggestions:Sugg[];context_stock_suggestions?:Sugg[];inventory_suggestions:InvSugg[];
 snapshot_sample_id?:string;snapshot_collected_at?:string;snapshot_received_at?:string;snapshot_id:string;
};
export type ComponentRow={id:string;org_id:string;agent_id?:string|null;snapshot_id:string;facts:Record<string,unknown>;
 match_state:string;manual_action?:string;version:number;first_seen_at:string;last_seen_at:string;source:string;collected_at?:string;
 class?:string;peripheral_kind?:string;hostname:string;identifiers:Ident[];matches:Match[];linked_asset?:LinkedAsset|null;candidates:Candidate[]};

export const componentLabels:Record<string,[string,string]>={
 cpu:['Процессор','CPU'],memory_module:['Модуль памяти','Memory module'],disk:['Накопитель','Disk'],
 gpu:['Видеокарта','Graphics adapter'],nic:['Сетевой адаптер','Network adapter'],
 baseboard:['Системная плата','Motherboard'],chassis:['Корпус','Chassis'],monitor:['Монитор','Monitor'],peripheral:['Периферия','Peripheral']
};
export function componentLabel(kind:string|undefined,lang:Lang):string{
 const v=componentLabels[kind||''];return v?v[lang==='ru'?0:1]:(kind||'—');
}
export const peripheralLabels:Record<string,[string,string]>={
 monitor:['Монитор','Monitor'],printer:['Принтер','Printer'],keyboard:['Клавиатура','Keyboard'],mouse:['Мышь','Mouse'],peripheral:['Периферия','Peripheral']
};
export function peripheralLabel(kind:string|undefined,lang:Lang):string{
 const v=peripheralLabels[kind||''];return v?v[lang==='ru'?0:1]:(kind||(lang==='ru'?'Периферия':'Peripheral'));
}
export function sourceLabel(s:string,lang:Lang):string{return s==='offline'?(lang==='ru'?'Файл JSON':'JSON file'):(lang==='ru'?'Агент':'Agent')}
export function matchStateLabel(s:string,lang:Lang):string{
 const m:Record<string,[string,string]>={unmatched:['Кандидат','Candidate'],matched:['Сопоставлено','Matched'],ambiguous:['Неоднозначно','Ambiguous'],conflict:['Конфликт','Conflict'],ignored:['Не учитывается','Ignored']};
 return m[s]?.[lang==='ru'?0:1]||s;
}
export function accountingLabel(s:string|undefined|null,lang:Lang):string{
 const m:Record<string,[string,string]>={unrecorded:['Не на учёте','Not booked'],booked:['На учёте','Booked'],written_off:['Списано с учёта','Written off']};
 return s?(m[s]?.[lang==='ru'?0:1]||s):'—';
}
export function lifecycleStateLabel(s:string|undefined|null,lang:Lang):string{
 const m:Record<string,[string,string]>={create:['Создать','Create'],reuse:['Использовать существующую','Reuse existing'],conflict:['Конфликт с существующей','Conflict with existing'],ambiguous:['Неоднозначный выбор','Ambiguous match'],skipped:['Пропустить','Skip']};
 return m[s||'']?.[lang==='ru'?0:1]||s||'—';
}
export function suggestionStatusLabel(s:string,lang:Lang):string{
 const m:Record<string,[string,string]>={suggested:['Предложение','Suggested'],confirmed:['Подтверждено','Confirmed'],rejected:['Отклонено','Rejected'],stale:['Устарело','Stale']};
 return m[s]?.[lang==='ru'?0:1]||s;
}
export function operationLabel(s:string,lang:Lang):string{
 const m:Record<string,[string,string]>={install_asset:['Установить отдельный актив','Install standalone asset'],move_component:['Переместить из другого ПК','Move from another PC'],accept_component:['Принять на учёт','Accept into accounting'],remove_component:['Демонтировать на склад','Move to warehouse']};
 return m[s]?.[lang==='ru'?0:1]||s;
}
export function discrepancyKindLabel(kind:string,lang:Lang):string{
 const m:Record<string,[string,string]>={missing:['Отсутствует','Missing'],added:['Обнаружено новое','Added'],changed:['Изменилось','Changed'],accounting:['Учётное расхождение','Accounting mismatch']};
 return m[kind]?.[lang==='ru'?0:1]||kind;
}
export function discrepancyStatusLabel(status:string,lang:Lang):string{
 const m:Record<string,[string,string]>={open:['Открыто','Open'],acknowledged:['Принято к сведению','Acknowledged'],ignored:['Игнорируется','Ignored']};
 return m[status]?.[lang==='ru'?0:1]||status;
}

export function discrepancyNote(d:Disc,lang:Lang):string{
 if(d.details?.reason!=='peripheral_link_review')return '';
 const ru=lang==='ru';
 const issue=String(d.details.issue||'');
 const issues:Record<string,[string,string]>={
  organization_or_target_missing:['карточка недоступна или относится к другой организации','the card is missing or belongs to another organization'],
  invalid_target_type:['неподходящий тип карточки','the card has an incompatible type'],
  target_identifier_conflict:['конфликт идентификаторов карточки','the card has an identifier conflict'],
  type_incompatible:['тип периферии не совпадает','the peripheral type does not match'],
  manufacturer_incompatible:['производитель не совпадает','the manufacturer does not match'],
  strong_identifier_conflict:['сильный идентификатор не совпадает','the strong identifier conflicts'],
  strong_identifier_unverified:['сильный идентификатор не подтверждён','the strong identifier is not confirmed'],
  weak_identity_unverified:['слабая идентификация не подтверждена','the weak identity is not confirmed']
 };
 const reason=issues[issue]?.[ru?0:1]||(ru?'связь требует ручной проверки':'the link requires manual review');
 const observed=String(d.details.observed_serial||''),target=String(d.details.target_serial||'');
 const serials=observed||target?(ru?` (наблюдение: ${observed||'—'}, карточка: ${target||'—'})`:` (observed: ${observed||'—'}, card: ${target||'—'})`):'';
 return ru
  ?`Ранее созданная связь периферии требует проверки: ${reason}${serials}. Карточка и связь автоматически не изменены; примите расхождение к сведению или исправьте вручную.`
  :`A previously created peripheral link needs review: ${reason}${serials}. The card and link were not changed automatically; acknowledge the discrepancy or resolve it manually.`;
}

export function factText(facts:Record<string,unknown>,keys:string|string[]):string{
 const list=Array.isArray(keys)?keys:[keys];
 for(const key of list){const v=facts[key];if(typeof v==='string'&&v.trim())return v.trim();if(typeof v==='number'&&Number.isFinite(v))return String(v)}
 return '';
}
export function componentTitle(c:Component,lang:Lang):string{
 const f=c.facts||{};
 return factText(f,['model','name','product','part_number'])||componentLabel(String(f.component||''),lang);
}
export function componentSubtitle(c:Component,lang:Lang):string{
 const f=c.facts||{},parts:string[]=[];
 const kind=String(f.component||'');
 if(kind==='cpu'){
  const cores=f.cores,threads=f.threads;const bits:string[]=[];
  if(cores)bits.push(lang==='ru'?`${cores} ядер`:`${cores} cores`);if(threads)bits.push(lang==='ru'?`${threads} потоков`:`${threads} threads`);
  const fr=factText(f,'frequency_mhz');if(fr)bits.push(`${Math.round(Number(fr))} МГц`);
  if(bits.length)parts.push(bits.join(' · '));
  const vendor=factText(f,['manufacturer','vendor']);if(vendor)parts.push(vendor);
 } else if(kind==='memory_module'){
  const size=Number(f.size_bytes);if(size>0)parts.push(`${(size/1073741824).toLocaleString(undefined,{maximumFractionDigits:1})} ${lang==='ru'?'ГБ':'GB'}`);
  const type=factText(f,'type');if(type)parts.push(type);const speed=factText(f,'speed_mts');if(speed)parts.push(speed+' МТ/с');
  const loc=factText(f,'locator');if(loc)parts.push(loc);const mfr=factText(f,'manufacturer');if(mfr)parts.push(mfr);
 } else if(kind==='disk'){
  const size=Number(f.size_bytes);if(size>0)parts.push(`${(size/1073741824).toLocaleString(undefined,{maximumFractionDigits:1})} ${lang==='ru'?'ГБ':'GB'}`);
  const iface=factText(f,'interface');if(iface)parts.push(iface);const media=factText(f,'media_type');if(media)parts.push(media.toUpperCase());
  const serial=factText(f,'serial_number');if(serial)parts.push((lang==='ru'?'S/N ':'Serial ')+serial);
  const fw=factText(f,'firmware');if(fw)parts.push('FW '+fw);
 } else if(kind==='gpu'){
  const vendor=factText(f,['manufacturer','vendor']);if(vendor)parts.push(vendor);const pci=factText(f,'pci_id');if(pci)parts.push(pci);
  const mfr=factText(f,'model');if(mfr&&mfr!==componentTitle(c,lang))parts.push(mfr);
 } else if(kind==='nic'){
  const mac=factText(f,['permanent_mac','mac']);if(mac)parts.push(mac);const type=factText(f,'type');if(type)parts.push(type);
 } else if(kind==='baseboard'){
  const mfr=factText(f,['manufacturer','vendor']);if(mfr)parts.push(mfr);const ver=factText(f,'version');if(ver)parts.push(ver);
  const serial=factText(f,'serial_number');if(serial)parts.push((lang==='ru'?'S/N ':'Serial ')+serial);
 } else if(kind==='chassis'){
  const mfr=factText(f,['manufacturer','vendor']);if(mfr)parts.push(mfr);const type=factText(f,'type');if(type)parts.push(type);
 } else {
  const mfr=factText(f,['manufacturer','vendor']);if(mfr)parts.push(mfr);
  const serial=factText(f,'serial_number');if(serial)parts.push((lang==='ru'?'S/N ':'Serial ')+serial);
 }
 return parts.join(' · ');
}
