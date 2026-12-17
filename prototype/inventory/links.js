const $=id=>document.getElementById(id);let lang='ru';
const labels={ru:{title:'Связанные записи',add:'Добавить связь',heading:'Добавить связь',kindLabel:'Тип записи',searchLabel:'Поиск по названию',targetLabel:'Запись',hint:'В списке только доступные записи. Связь не меняет права доступа.',cancel:'Отмена',save:'Связать'},en:{title:'Related records',add:'Add link',heading:'Add link',kindLabel:'Record type',searchLabel:'Search by name',targetLabel:'Record',hint:'Only accessible records are listed. Linking does not grant access.',cancel:'Cancel',save:'Link'}};
const all={runbook:['Инструкция по восстановлению','Настройка сети'],vault:['SSH access','Backup credentials'],asset:['Office','Server B']};
function render(){const row=all[$('kind').value].filter(v=>v.toLowerCase().includes($('query').value.toLowerCase()));$('target').replaceChildren(...row.map(v=>new Option(v,v)))}
$('locale').onclick=()=>{lang=lang==='ru'?'en':'ru';for(const [k,v] of Object.entries(labels[lang]))$(k).textContent=v;$('locale').textContent=lang==='ru'?'EN':'RU'};
$('theme').onclick=()=>document.documentElement.dataset.theme=document.documentElement.dataset.theme==='dark'?'light':'dark';
$('add').onclick=()=>$('modal').showModal();$('cancel').onclick=()=>$('modal').close();$('query').oninput=render;$('kind').onchange=render;
$('form').onsubmit=e=>{e.preventDefault();const li=document.createElement('li');li.textContent=$('target').value;$('links').append(li);$('modal').close()};
