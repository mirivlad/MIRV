const $=id=>document.getElementById(id);let lang='ru';
const labels={ru:{heading:'Перенос в другую организацию',label:'Организация назначения',hint:'Устройство переносится вместе с установленными комплектующими. Ссылки на помещения и сотрудников прежней организации будут очищены.',transfer:'Перенести в организацию',cancel:'Отмена',save:'Перенести'},en:{heading:'Transfer to another organization',label:'Destination organization',hint:'Equipment and all installed components move together. Former organization directory references are cleared.',transfer:'Transfer to organization',cancel:'Cancel',save:'Transfer'}};
$('locale').onclick=()=>{lang=lang==='ru'?'en':'ru';for(const [k,v] of Object.entries(labels[lang]))$(k).textContent=v;$('locale').textContent=lang==='ru'?'EN':'RU'};
$('theme').onclick=()=>document.documentElement.dataset.theme=document.documentElement.dataset.theme==='dark'?'light':'dark';
$('transfer').onclick=()=>$('modal').showModal();$('cancel').onclick=()=>$('modal').close();
$('form').onsubmit=e=>{e.preventDefault();$('org').textContent='Организация B';$('history').textContent='A → B';$('modal').close()};
