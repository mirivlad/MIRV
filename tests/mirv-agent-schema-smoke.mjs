// Dependency-free smoke test for the MIRV Agent snapshot v1 JSON Schema.
// It intentionally implements only the JSON Schema keywords used by the
// committed canonical schema, so CI needs no extra packages.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {resolve} from 'node:path';

const schema=JSON.parse(await readFile(resolve('docs/schemas/mirv-agent-snapshot-v1.schema.json'),'utf8'));
const fixtures=[
 ['tests/fixtures/mirv-agent/snapshot-windows-agent.json',true],
 ['tests/fixtures/mirv-agent/snapshot-linux-agent.json',true],
 ['tests/fixtures/mirv-agent/snapshot-offline-partial.json',true],
 ['tests/fixtures/mirv-agent/snapshot-real-pc.json',true],
 ['agent/internal/collector/testdata/golden/linux-amd64.json',true],
 ['agent/internal/collector/testdata/golden/linux-arm64.json',true],
 ['agent/internal/collector/testdata/golden/windows-amd64.json',true],
 ['agent/internal/collector/testdata/golden/windows-legacy-amd64.json',true]
];

function typeOf(v){
 if(v===null)return 'null';
 if(Array.isArray(v))return 'array';
 if(Number.isInteger(v))return 'integer';
 return typeof v;
}
function matchesType(v,t){
 if(t==='number')return typeof v==='number'&&Number.isFinite(v);
 if(t==='integer')return Number.isInteger(v);
 return typeOf(v)===t;
}
function resolveRef(ref){
 if(!ref.startsWith('#/'))throw new Error('unsupported ref '+ref);
 return ref.slice(2).split('/').reduce((o,k)=>o[k.replaceAll('~1','/').replaceAll('~0','~')],schema);
}
function validate(value,node,path='$',errors=[]){
 if(node===true)return errors;
 if(node===false){errors.push(path+': schema false');return errors;}
 if(node.$ref){validate(value,resolveRef(node.$ref),path,errors);return errors;}
 if(node.anyOf){
  const ok=node.anyOf.some(n=>validate(value,n,path,[]).length===0);
  if(!ok)errors.push(path+': anyOf failed');
  return errors;
 }
 if(node.type!==undefined){
  const ts=Array.isArray(node.type)?node.type:[node.type];
  if(!ts.some(t=>matchesType(value,t))){errors.push(path+': expected '+ts.join('|')+', got '+typeOf(value));return errors;}
 }
 if(node.const!==undefined&&JSON.stringify(value)!==JSON.stringify(node.const))errors.push(path+': const mismatch');
 if(node.enum&&!node.enum.some(x=>JSON.stringify(x)===JSON.stringify(value)))errors.push(path+': enum mismatch');
 if(typeof value==='string'){
  if(node.minLength!==undefined&&value.length<node.minLength)errors.push(path+': too short');
  if(node.maxLength!==undefined&&value.length>node.maxLength)errors.push(path+': too long');
  if(node.pattern&&!new RegExp(node.pattern).test(value))errors.push(path+': pattern mismatch');
  if(node.format==='date-time'&&(Number.isNaN(Date.parse(value))||!/Z$/.test(value)))errors.push(path+': bad date-time');
 }
 if(typeof value==='number'){
  if(node.minimum!==undefined&&value<node.minimum)errors.push(path+': below minimum');
  if(node.maximum!==undefined&&value>node.maximum)errors.push(path+': above maximum');
 }
 if(Array.isArray(value)){
  if(node.minItems!==undefined&&value.length<node.minItems)errors.push(path+': too few items');
  if(node.maxItems!==undefined&&value.length>node.maxItems)errors.push(path+': too many items');
  if(node.items)value.forEach((v,i)=>validate(v,node.items,path+'['+i+']',errors));
 }
 if(value&&typeof value==='object'&&!Array.isArray(value)){
  if(Array.isArray(node.required))for(const k of node.required)if(!(k in value))errors.push(path+': missing '+k);
  const props=node.properties||{};
  for(const [k,v] of Object.entries(value)){
   if(k in props)validate(v,props[k],path+'.'+k,errors);
   else if(node.additionalProperties===false)errors.push(path+': unexpected '+k);
   else if(node.additionalProperties&&typeof node.additionalProperties==='object')validate(v,node.additionalProperties,path+'.'+k,errors);
  }
 }
 if(Array.isArray(node.allOf))for(const n of node.allOf)validate(value,n,path,errors);
 if(node.if){
  const ok=validate(value,node.if,path,[]).length===0;
  if(ok&&node.then)validate(value,node.then,path,errors);
  if(!ok&&node.else)validate(value,node.else,path,errors);
 }
 return errors;
}
const clone=x=>JSON.parse(JSON.stringify(x));

for(const [file,expected] of fixtures){
 const data=JSON.parse(await readFile(resolve(file),'utf8'));
 const errors=validate(data,schema);
 assert.equal(errors.length,0,file+' should be valid: '+errors.join('; '));
 assert.equal(expected,true);
 console.log('PASS valid golden fixture '+file);
}
const base=JSON.parse(await readFile(resolve(fixtures[0][0]),'utf8'));

const extra=clone(base);
extra.future_field={nested:true};
extra.sections.future_section={value:1};
extra.sections.smbios.future_field=null;
assert.deepEqual(validate(extra,schema),[],'unknown future fields must not break v1');
console.log('PASS unknown future fields tolerated');

const invalidCases=[
 ['missing agent_id for agent source',d=>{delete d.agent_id;}],
 ['bad sample_id version',d=>{d.sample_id='7f3c2b1a-9d4e-1a6b-8c2d-1e5f7a9b0c3d';}],
 ['wrong schema version',d=>{d.schema_version=2;}],
 ['wrong field type',d=>{d.sections.cpu.total_cores='twelve';}],
 ['unknown fact false instead of null',d=>{d.sections.gpus=false;}],
 ['agent_id on offline source',d=>{d.source='offline';d.agent_id='2a6d8c4e-1b3f-4c5a-9e7d-6f8a0b2c4d6e';}],
 ['too many diagnostic entries',d=>{d.errors=Array.from({length:101},(_,i)=>({code:'collector.failed',message:'err '+i}));}]
];
for(const [name,mutate] of invalidCases){
 const data=clone(base);mutate(data);
 assert.ok(validate(data,schema).length>0,'expected invalid: '+name);
 console.log('PASS rejected '+name);
}
console.log('MIRV Agent schema smoke passed.');
