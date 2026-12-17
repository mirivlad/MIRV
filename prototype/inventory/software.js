const $=id=>document.getElementById(id);let lang='ru';
const labels={ru:{title:'ПО и лицензии',heading:'ПО и лицензии',vlabel:'Версия ПО',tlabel:'Тип лицензии',slabel:'Количество мест',elabel:'Действует до',hint:'Срок и количество можно не указывать. Ключи храните в Vault.',edit:'Редактировать',cancel:'Отмена',save:'Сохранить'},en:{title:'Software and licenses',heading:'Software and licenses',vlabel:'Software version',tlabel:'License type',slabel:'License seats',elabel:'Valid until',hint:'Expiry and seats are optional. Keep keys in Vault.',edit:'Edit',cancel:'Cancel',save:'Save'}};
$('locale').onclick=()=>{lang=lang==='ru'?'en':'ru';for(const [k,v] of Object.entries(labels[lang]))$(k).textContent=v;$('locale').textContent=lang==='ru'?'EN':'RU'};
$('theme').onclick=()=>document.documentElement.dataset.theme=document.documentElement.dataset.theme==='dark'?'light':'dark';
$('edit').onclick=()=>$('modal').showModal();$('cancel').onclick=()=>$('modal').close();
$('form').onsubmit=e=>{e.preventDefault();$('data').textContent=[$('version').value,$('type').value,$('seats').value].filter(Boolean).join(' · ');$('expiry').textContent=$('until').value;$('modal').close()};
