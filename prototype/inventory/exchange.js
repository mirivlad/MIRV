const $=id=>document.getElementById(id);let lang='ru';
const labels={ru:{title:'Активы',heading:'Импорт / экспорт',exchange:'Импорт / экспорт',olabel:'Организация',ilabel:'Импорт новых карточек',hint:'Проверьте файл перед импортом. Существующие карточки не изменяются.',close:'Закрыть',preview:'Проверить',save:'Импортировать'},en:{title:'Assets',heading:'Import / export',exchange:'Import / export',olabel:'Organization',ilabel:'Import new assets',hint:'Validate the file before importing. Existing records are not changed.',close:'Close',preview:'Validate',save:'Import'}};
$('locale').onclick=()=>{lang=lang==='ru'?'en':'ru';for(const [k,v] of Object.entries(labels[lang]))$(k).textContent=v;$('locale').textContent=lang==='ru'?'EN':'RU'};
$('theme').onclick=()=>$('modal').ownerDocument.documentElement.dataset.theme=document.documentElement.dataset.theme==='dark'?'light':'dark';
$('exchange').onclick=()=>$('modal').showModal();$('close').onclick=()=>$('modal').close();
$('file').onchange=()=>{$('save').disabled=true;$('result').textContent=''};
$('preview').onclick=()=>{if(!$('file').files.length)return;$('result').textContent=lang==='ru'?'3 карточки готовы к созданию':'3 assets ready to create';$('save').disabled=false};
$('form').onsubmit=e=>{e.preventDefault();$('modal').close()};
